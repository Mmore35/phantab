// This adapter only runs on a GitHub-hosted runner from the protected default branch.
// Host, repository and API paths are fixed here. No checkout tooling gets the App token.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { assets, downloads, gate } from './release-policy.mjs';

const repo = 'Mmore35/phantab';
export const workflow = 'prepare-release.yml';
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const run = (cmd, args, options = {}) => execFileSync(cmd, args, {
  encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], timeout: 90000, maxBuffer: 16000000, ...options,
});

export function git(...args) {
  const { PATH, SystemRoot } = process.env;
  return run('git', args, { env: { PATH, SystemRoot, GIT_TERMINAL_PROMPT: '0' } });
}

export function history(base, tip) {
  assert.match(base, /^[a-f0-9]{40}$/);
  assert.match(tip, /^[a-f0-9]{40}$/);
  const lines = git('log', '--first-parent', '--format=%H %ct %P', base + '..' + tip).trim();
  if (!lines) {
    assert.equal(base, tip, 'Stable release is ahead of this checkout');
    return [];
  }
  const commits = lines.split('\n').reverse().map(line => {
    const [sha, time, parent, head, extra] = line.split(' ');
    assert(!extra && parent, 'Unsupported commit topology');
    const paths = git('diff', '--no-renames', '--name-only', '-z', parent, sha).split('\0').filter(Boolean);
    return { sha, at: Number(time) * 1000, parent, head, paths };
  });
  assert.equal(commits[0].parent, base, 'Latest release is not on the main line');
  return commits;
}

export async function retryRead(operation) {
  for (let n = 0; ; n++) {
    try { return await operation(); } catch (error) {
      const transient = error.code === 'ETIMEDOUT' ||
        /timeout|timed out|ECONNRESET|TLS handshake|HTTP 50[234]|unexpected EOF|no valid Sigstore/i.test(String(error.stderr ?? ''));
      if (n >= 2 || !transient) throw error;
      await sleep(1000 * 2 ** n);
    }
  }
}

export class Github {
  constructor(write = false) {
    this.write = write;
  }

  async get(path, optional = false) {
    try {
      return await retryRead(() => JSON.parse(run('gh', ['api', 'repos/' + repo + '/' + path])));
    } catch (error) {
      if (optional && /HTTP 404/.test(String(error.stderr))) return null;
      throw error;
    }
  }

  async list(path) {
    const rows = [];
    for (let page = 1; page <= 20; page++) {
      const chunk = await this.get(path + (path.includes('?') ? '&' : '?') + 'per_page=100&page=' + page);
      rows.push(...chunk);
      if (chunk.length < 100) return rows;
    }
    throw Error('Review pagination bound exceeded');
  }

  async mutate(method, path, body) {
    assert(this.write, 'Read-only execution');
    // Disabling this workflow also pauses an already running job at the next write.
    assert.equal((await this.get('actions/workflows/' + workflow)).state, 'active', 'Paused');
    // A lost response is reconciled by the next invocation. Never blindly retry a POST.
    return JSON.parse(run('gh', ['api', '-X', method, 'repos/' + repo + '/' + path, '--input', '-'],
      { input: JSON.stringify(body) }));
  }

  async checks(sha, branch, event, name, jobs, actor) {
    const base = `actions/workflows/${name}.yml/runs?head_sha=${sha}&event=${event}&branch=${encodeURIComponent(branch)}`;
    const [run] = (await this.get(base)).workflow_runs;
    if (!run) {
      // A tag without a build or a missing gate must not look like a successful check.
      throw Error(`No ${name} workflow for ${branch} at ${sha}. Check Actions delivery.`);
    }
    if (run.status !== 'completed') return false;
    if (actor) assert.equal(run.actor.login, actor, 'Tag was not pushed by the publisher');
    const results = await this.get(`actions/runs/${run.id}/jobs?per_page=100`);
    gate(run, results.jobs, { repo, sha, branch, event, workflow: name, jobs });
    return true;
  }

  async verify(release, sha) {
    const tag = release.tag_name;
    assets(release);
    const dir = mkdtempSync(join(tmpdir(), 'phantab-dist-'));
    try {
      await retryRead(() => run('gh', ['release', 'download', tag, '-R', repo, '-D', dir, '--skip-existing',
        ...release.assets.flatMap(a => ['--pattern', a.name])]));
      for (const a of release.assets) {
        const file = join(dir, a.name);
        const digest = createHash('sha256').update(readFileSync(file)).digest('hex');
        assert.equal(a.digest, 'sha256:' + digest, 'Wrong digest for ' + a.name);
        if (downloads.includes(a.name)) {
          // release.sh names the installed executable inside each raw binary's checksum.
          const binary = { 'phantab-windows-x64.exe': 'phantab.exe', 'phantab-macos-arm64': 'phantab' };
          assert.equal(readFileSync(file + '.sha256', 'utf8').trim(), digest + '  ' + (binary[a.name] ?? a.name));
        }
        await retryRead(() => run('gh', ['attestation', 'verify', file, '-R', repo,
          '--cert-identity', `https://github.com/${repo}/.github/workflows/release.yml@refs/tags/${tag}`,
          '--source-ref', 'refs/tags/' + tag, '--source-digest', sha, '--deny-self-hosted-runners']));
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
}
