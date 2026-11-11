import test from 'node:test';
import assert from 'node:assert/strict';
import { createGithubVerifier, githubVerifierConfig } from '../fleet/releases/auto/github-verify.js';

const NOW = 1700000000000;
const H = 'a'.repeat(64);
const pub = { publication_id: 'p', repo_id: 1, tag: 'v3.1.0' };
const assets = [
  { asset_id: 1, name: 'release-core.json', sha256: '1'.repeat(64), size: 100, verified: true },
  { asset_id: 2, name: 'hermes-mcs.bundle', sha256: '2'.repeat(64), size: 5000, verified: true },
];
const verification = { github_release_id: 777, assets };

function ghRelease(over = {}) {
  return { id: 777, tag_name: 'v3.1.0', draft: false, target_commitish: 'd'.repeat(40),
    assets: [
      { id: 11, name: 'release-core.json', size: 100, digest: 'sha256:' + '1'.repeat(64) },
      { id: 12, name: 'hermes-mcs.bundle', size: 5000, digest: 'sha256:' + '2'.repeat(64) },
    ], ...over };
}
const fetcher = body => async () => new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
const verify = f => createGithubVerifier({ token: 'synthetic-token', repository: 'o/r' }, { fetcher: f, now: () => NOW });

test('github-verify: release+asset digest一致でproof材料を返す', async () => {
  const out = await verify(fetcher(ghRelease()))({ pub, verification });
  assert.equal(out.observed_at, NOW);
  assert.equal(out.facts.github_release_id, 777);
  assert.equal(out.facts.assets.length, 2);
});

test('github-verify: tag/draft/id/asset不一致・API障害を拒否', async () => {
  for (const [name, body, status] of [
    ['tag違い', ghRelease({ tag_name: 'v9.9.9' }), 422],
    ['draft', ghRelease({ draft: true }), 422],
    ['id違い', ghRelease({ id: 778 }), 422],
    ['asset size違い', ghRelease({ assets: [ghRelease().assets[0], { ...ghRelease().assets[1], size: 1 }] }), 422],
    ['asset digest欠落', ghRelease({ assets: [ghRelease().assets[0], { id: 12, name: 'hermes-mcs.bundle', size: 5000 }] }), 422],
    ['asset過剰', ghRelease({ assets: [...ghRelease().assets, { id: 13, name: 'x', size: 1, digest: 'sha256:' + H }] }), 422],
    ['asset欠落', ghRelease({ assets: [ghRelease().assets[0]] }), 422],
  ]) {
    await assert.rejects(verify(fetcher(body))({ pub, verification }), e => e.status === status, name);
  }
  // HTTP 500・redirect・fetcher例外は503
  await assert.rejects(verify(async () => new Response('x', { status: 500 }))({ pub, verification }), e => e.status === 503);
  await assert.rejects(verify(async () => { throw new Error('net'); })({ pub, verification }), e => e.status === 503);
  const redirected = async () => new Response(null, { status: 302, headers: { location: 'https://evil.invalid' } });
  await assert.rejects(verify(redirected)({ pub, verification }), e => e.status === 503);
});

test('github-verify: configはtoken/repository両方必須', () => {
  assert.equal(githubVerifierConfig({}), null);
  assert.equal(githubVerifierConfig({ MCS_GITHUB_API_TOKEN: 'tok' }), null);
  assert.equal(githubVerifierConfig({ MCS_GITHUB_API_TOKEN: 'tok', MCS_GITHUB_REPOSITORY: 'bad repo' }), null);
  assert.deepEqual(githubVerifierConfig({ MCS_GITHUB_API_TOKEN: 'synthetic-token', MCS_GITHUB_REPOSITORY: 'o/r' }),
    { token: 'synthetic-token', repository: 'o/r' });
});
