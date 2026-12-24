import assert from 'node:assert/strict';

// Only known non-distribution paths can disappear from the release clock.
// Reconsider this list if packaging changes. README files inside packages may ship.
const support = /^(?:docs\/(?!INSTALL-(?:MAC|WINDOWS)\.md$)|bench\/|trials\/|crates\/[^/]+\/tests\/|crates\/phantab-testkit\/|crates\/[^/]+\/src\/.*\/tests(?:\.rs$|\/)|extension\/test\/|scripts\/store-test\/|\.github\/workflows\/store-test\.yml$|(?:README|CONTRIBUTING|CHANGELOG|SECURITY|onboarding\/README)\.md$)/;
// These changes don't ship bytes, but their approval travels with the next batch. The Store upload's files
// act as soon as they are merged, so merging them is the decision (docs/AUTOMATIC-RELEASES.md).
const controls = /^(?:scripts\/(?:security-tests\.txt|check\.sh|(?:prepare-release|reconcile-release|release-policy|release-github|store-upload)(?:\.test)?\.mjs)|\.github\/(?:CODEOWNERS|workflows\/(?:ci|prepare-release|store-upload)\.yml))$/;
// Only the narrow routine surface is delegated. Identity, permissions, interfaces,
// installer, updater and release tooling always need a revision-bound owner decision.
// Do not delegate whole engine modules. Even page reads and recovery enforce
// sign-in protections. The guardrails also depend on input.rs's keyboard parser.
export const inputState = 'crates/phantab-cdp/src/input.rs';
export const page = 'crates/phantab-cdp/src/page.rs';

// Limit input.rs to mouse transaction bookkeeping and the adjacent mouse tests.
// The keyboard parser and dispatch, all other methods, the test-module boundary
// and even the keyboard tests must remain byte-identical.
export function transactionsOnly(before, after) {
  const anchors = [
    "\n/// Mouse state with puppeteer's transactions:",
    '\n    pub(crate) fn move_to(',
    '\n#[cfg(test)]\nmod tests {\n',
    '\n    fn click_stages_move_press_release_together() {',
    '\n    fn move_while_pressed_reports_button() {',
  ];
  function outside(text) {
    const positions = anchors.map(anchor => text.indexOf(anchor));
    if (positions.some((p, i) => p < 0 || p !== text.lastIndexOf(anchors[i]) ||
      (i && p <= positions[i - 1]))) return null;
    const [state, move, , click, last] = positions;
    const block = text.slice(state, move);
    if (!block.includes('\nimpl Mouse {\n') || /\b(?:Keyboard|combo_keys|key_definition|keyboard_layout)\b/.test(block)) return null;
    if (text.slice(click, last).split('\n').some(line => line && !line.startsWith('    '))) return null;
    return [text.slice(0, state), text.slice(move, click), text.slice(last)];
  }
  const left = outside(before), right = outside(after);
  return !!left && !!right && left.every((s, i) => s === right[i]);
}

// page.rs also manages WebAuthn. Compare everything outside these existing
// mouse method bodies, including their signatures. Missing or ambiguous
// boundaries mean an owner must review the change.
export function mouseOnly(before, after) {
  const methods = [
    '    async fn send_mouse(&self, txn: Txn, params: Value) -> Result<(), CdpError> {',
    '    pub async fn mouse_click(&self, x: f64, y: f64) -> Result<(), CdpError> {',
    '    pub(crate) async fn mouse_press_release(&self) -> Result<(), CdpError> {',
  ];
  function outside(text) {
    const lines = text.split('\n');
    const kept = [];
    let start = 0;
    for (const signature of methods) {
      const i = lines.indexOf(signature);
      if (i < start || lines.lastIndexOf(signature) !== i) return null;
      const end = lines.indexOf('    }', i + 1);
      if (end < 0 || lines.slice(i + 1, end).some(line => line && !line.startsWith('        '))) return null;
      kept.push(lines.slice(start, i + 1).join('\n'));
      start = end;
    }
    kept.push(lines.slice(start).join('\n'));
    return kept;
  }
  const left = outside(before), right = outside(after);
  return !!left && !!right && left.every((s, i) => s === right[i]);
}

export const profiles = 'crates/phantab/src/engine/profiles.rs';

// The refusal diagnostic runs only after target selection failed. Keep actual
// selection, permissions and profile loading under explicit owner review.
export function diagnosticOnly(before, after) {
  const part = /(?:^    \/\/\/[^\n]*\n)*^    fn not_allowed\([^\n]*\) -> EngineError \{\n([\s\S]*?)^    \}$/gm;
  function split(text) {
    const matches = [...text.matchAll(part)];
    if (matches.length !== 1) return null;
    const [match] = matches;
    const signature = match[0].match(/^    fn not_allowed.*$/m)[0];
    if (/^\s*(?:pub\b|(?:async )?fn\b|impl\b|unsafe\b|mod\b|#\[)/m.test(match[1])) return null;
    return [text.slice(0, match.index), signature, text.slice(match.index + match[0].length)];
  }
  const left = split(before), right = split(after);
  return !!left && !!right && left.every((s, i) => s === right[i]);
}

export function classify(paths, { diagnostic = false, mouse = false, transactions = false } = {}) {
  const shipped = paths.filter(path => !support.test(path));
  if (!shipped.length) return 'skip';
  if (shipped.every(path => controls.test(path))) return 'control';
  return shipped.every(path => (path === inputState && transactions) || (path === page && mouse) ||
    (path === profiles && diagnostic)) ? 'routine' : 'owner';
}

// Map added lines to their actual section in the resulting file. Old entries, even
// an existing Added heading in Unreleased, are irrelevant to the new decision.
export function routineNotes(text, patch) {
  const lines = text.split('\n');
  let section, heading, bullets = 0;
  const added = new Set();
  let index;
  for (const line of patch.split('\n')) {
    const hunk = line.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (hunk) index = Number(hunk[1]) - 1;
    else if (index !== undefined && line.startsWith('+')) added.add(index++);
    else if (index !== undefined && line.startsWith(' ')) index++;
  }
  for (const [i, line] of lines.entries()) {
    if (line.startsWith('## ')) { section = line; heading = ''; }
    if (line.startsWith('### ')) heading = line;
    if (!added.has(i) || !line.trim()) continue;
    if (section !== '## Unreleased') return false;
    if (line === section) continue;
    if (!['### Fixed', '### Performance'].includes(heading)) return false;
    if (/^- \S/.test(line)) bullets++;
    else if (line !== heading && !/^  \S/.test(line)) return false;
  }
  return bullets > 0 && text.split(/^## /m)[1]?.startsWith('Unreleased\n') &&
    text.match(/^## Unreleased$/gm)?.length === 1;
}

export function batchDelay(changes, now) {
  if (!changes.length) return 0;
  assert(changes.every(c => Number.isFinite(c.at) && c.at <= now), 'Invalid merge time');
  const times = changes.map(c => c.at);
  return Math.max(0, Math.min(Math.min(...times) + 7200000, Math.max(...times) + 1800000) - now);
}

export function due(changes, now, expedite) {
  return changes.length > 0 && (batchDelay(changes, now) === 0 || expedite);
}

// Notifications are only a reason to re-read GitHub. No ref, asset, decision
// or executable input from a notification enters the publisher.
export function trustedWake(event, payload, repo, owner) {
  if (event === 'issue_comment') {
    const c = payload.comment;
    return payload.action === 'created' && !!payload.issue?.pull_request &&
      c?.user?.id === owner && !c.performed_via_github_app &&
      /^\/release-approve [a-f0-9]{40}$/.test(c.body?.trim());
  }
  if (event !== 'workflow_run') return ['push', 'schedule', 'workflow_dispatch'].includes(event);
  const run = payload.workflow_run;
  if (payload.action !== 'completed' || run?.conclusion !== 'success' ||
      run.head_repository?.full_name !== repo || run.actor?.id !== 372438868) return false;
  const ci = run.path === '.github/workflows/ci.yml';
  const release = run.path === '.github/workflows/release.yml';
  if (run.event === 'pull_request') return (ci || release) && /^auto-release\/v\d+\.\d+\.\d+$/.test(run.head_branch);
  return run.event === 'push' && ((ci && run.head_branch === 'main') ||
    (release && /^v\d+\.\d+\.\d+$/.test(run.head_branch)));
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
    (Number.isSafeInteger(fixer) && fixer > 0 && [owner, fixer].includes(pr.user.id) && pr.merged_by.id === fixer);
  return kind === 'routine' && trusted && pr.head.repo?.full_name === pr.base.repo.full_name;
}

export function strictMain(rules) {
  const status = rules.find(r => r.type === 'required_status_checks' && r.parameters.strict_required_status_checks_policy &&
    ['windows', 'macos'].every(name => r.parameters.required_status_checks.some(s =>
      s.context === name && s.integration_id === 15368)));
  assert(status, 'Main must require a current PR with both GitHub Actions checks');
  assert(rules.some(r => r.type === 'pull_request' && r.parameters?.require_code_owner_review &&
    r.parameters.dismiss_stale_reviews_on_push), 'Main must require current code owner review');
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
