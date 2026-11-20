import test from 'node:test';
import assert from 'node:assert/strict';
import { createGithubVerifier, githubVerifierConfig } from '../fleet/releases/auto/github-verify.js';

const NOW = 1700000000000;
const H = 'a'.repeat(64);
const TAG_OID = 'e'.repeat(40), COMMIT = 'f'.repeat(40);
const pub = { publication_id: 'p', repo_id: 1, tag: 'v3.1.0', tag_oid: TAG_OID, source_commit: COMMIT };
const assets = [
  { asset_id: 1, name: 'release-core.json', sha256: '1'.repeat(64), size: 100, verified: true },
  { asset_id: 2, name: 'hermes-mcs.bundle', sha256: '2'.repeat(64), size: 5000, verified: true },
];
const verification = { github_release_id: 777, assets };

function ghRelease(over = {}) {
  return { id: 777, tag_name: 'v3.1.0', draft: false, immutable: true, prerelease: false,
    target_commitish: COMMIT,
    assets: [
      { id: 11, name: 'release-core.json', size: 100, digest: 'sha256:' + '1'.repeat(64) },
      { id: 12, name: 'hermes-mcs.bundle', size: 5000, digest: 'sha256:' + '2'.repeat(64) },
    ], ...over };
}
// tag解決の既定: annotated tag 1段 (ref→tag object→commit)
const tagRef = (over = {}) => ({ ref: 'refs/tags/v3.1.0', object: { sha: TAG_OID, type: 'tag' }, ...over });
const tagObj = (sha, type, target, over = {}) => ({ sha, object: { sha: target, type }, ...over });
const json = body => new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
// URL別にrelease/ref/tag objectを返す合成fetcher。handlersで個別差替え可能。
function routed({ release = ghRelease(), ref = tagRef(), tags = { [TAG_OID]: tagObj(TAG_OID, 'commit', COMMIT) } } = {}) {
  return async url => {
    if (url.includes('/releases/')) return json(release);
    if (url.includes('/git/ref/tags/')) return json(ref);
    if (url.includes('/git/tags/')) {
      const oid = url.split('/git/tags/')[1];
      const body = tags[oid];
      return body ? json(body) : new Response('nf', { status: 404 });
    }
    return new Response('nf', { status: 404 });
  };
}
const verify = f => createGithubVerifier({ token: 'synthetic-token', repository: 'o/r' }, { fetcher: f, now: () => NOW });

test('github-verify: release+asset digest+tag peel一致でproof材料を返す', async () => {
  const out = await verify(routed())({ pub, verification });
  assert.equal(out.observed_at, NOW);
  assert.equal(out.facts.github_release_id, 777);
  assert.equal(out.facts.assets.length, 2);
  assert.equal(out.facts.tag_oid, TAG_OID);
  assert.equal(out.facts.peeled_commit, COMMIT);
});

test('github-verify: tag/draft/id/asset不一致・API障害を拒否', async () => {
  for (const [name, opts, status] of [
    ['tag違い', { release: ghRelease({ tag_name: 'v9.9.9' }) }, 422],
    ['draft', { release: ghRelease({ draft: true }) }, 422],
    ['immutable false', { release: ghRelease({ immutable: false }) }, 422],
    ['immutable欠落', { release: (({ immutable: _immutable, ...release }) => release)(ghRelease()) }, 422],
    ['id違い', { release: ghRelease({ id: 778 }) }, 422],
    ['asset size違い', { release: ghRelease({ assets: [ghRelease().assets[0], { ...ghRelease().assets[1], size: 1 }] }) }, 422],
    ['asset digest欠落', { release: ghRelease({ assets: [ghRelease().assets[0], { id: 12, name: 'hermes-mcs.bundle', size: 5000 }] }) }, 422],
    ['asset過剰', { release: ghRelease({ assets: [...ghRelease().assets, { id: 13, name: 'x', size: 1, digest: 'sha256:' + H }] }) }, 422],
    ['asset欠落', { release: ghRelease({ assets: [ghRelease().assets[0]] }) }, 422],
  ]) {
    await assert.rejects(verify(routed(opts))({ pub, verification }), e => e.status === status, name);
  }
  // HTTP 500・redirect・fetcher例外は503
  await assert.rejects(verify(async () => new Response('x', { status: 500 }))({ pub, verification }), e => e.status === 503);
  await assert.rejects(verify(async () => { throw new Error('net'); })({ pub, verification }), e => e.status === 503);
  const redirected = async () => new Response(null, { status: 302, headers: { location: 'https://evil.invalid' } });
  await assert.rejects(verify(redirected)({ pub, verification }), e => e.status === 503);
});

// AT025/AT002: GitHub releaseのimmutable/prerelease属性をregister照合で検査する
test('github-verify: immutable!=true・prerelease==trueのreleaseを拒否', async () => {
  for (const [name, over] of [
    ['immutable欠落', { immutable: undefined }],
    ['immutable false', { immutable: false }],
    ['immutable非bool', { immutable: 'true' }],
    ['prerelease true', { prerelease: true }],
  ]) {
    await assert.rejects(verify(routed({ release: ghRelease(over) }))({ pub, verification }),
      e => e.status === 422 && e.code === 'GITHUB_RELEASE_MISMATCH', name);
  }
  // prerelease=false/欠落は受理(拒否対象は==trueのみ)、immutable=true必須は既定fixtureで担保
  const noPrerelease = ghRelease(); delete noPrerelease.prerelease;
  const out = await verify(routed({ release: noPrerelease }))({ pub, verification });
  assert.equal(out.facts.github_release_id, 777);
});

// AT004相当: annotated tag多段peel・軽量tag・異常形状の拒否
test('github-verify: tag peel — 多段annotated/lightweight受理・異常拒否', async () => {
  const T1 = '3'.repeat(40), T2 = '1'.repeat(40), T3 = '2'.repeat(40);
  // 多段annotated: ref→T3(tag)→T2(tag)→T1(tag)→commit
  const deep = routed({
    ref: tagRef({ object: { sha: T3, type: 'tag' } }),
    tags: {
      [T3]: tagObj(T3, 'tag', T2), [T2]: tagObj(T2, 'tag', T1), [T1]: tagObj(T1, 'commit', COMMIT),
    },
  });
  const deepPub = { ...pub, tag_oid: T3 };
  const out = await verify(deep)({ pub: deepPub, verification });
  assert.equal(out.facts.peeled_commit, COMMIT);
  // 軽量tag: ref→commit直結(tag_oid=commit OID)
  const light = routed({ ref: tagRef({ object: { sha: COMMIT, type: 'commit' } }), tags: {} });
  const lightPub = { ...pub, tag_oid: COMMIT };
  const out2 = await verify(light)({ pub: lightPub, verification });
  assert.equal(out2.facts.peeled_commit, COMMIT);
  // ref名不一致(refs/heads等)・tag_oid不一致・peel先commit不一致を拒否
  for (const [name, opts, p] of [
    ['ref名違い', { ref: tagRef({ ref: 'refs/heads/v3.1.0' }) }, pub],
    ['tag_oid違い', { ref: tagRef({ object: { sha: '3'.repeat(40), type: 'tag' } }) }, pub],
    ['commit違い', { tags: { [TAG_OID]: tagObj(TAG_OID, 'commit', '4'.repeat(40)) } }, pub],
    ['非commit終端', { tags: { [TAG_OID]: tagObj(TAG_OID, 'tree', '5'.repeat(40)) } }, pub],
    ['循環', { tags: { [TAG_OID]: tagObj(TAG_OID, 'tag', TAG_OID) } }, pub],
    ['8段超過', (() => {
      const oids = Array.from({ length: 10 }, (_, i) => i.toString(16).padStart(40, '0'));
      return {
        ref: tagRef({ object: { sha: oids[0], type: 'tag' } }),
        tags: Object.fromEntries(oids.slice(0, 9).map((o, i) => [o, tagObj(o, 'tag', oids[i + 1])])),
      };
    })(), { ...pub, tag_oid: '0'.repeat(40) }],
  ]) {
    await assert.rejects(verify(routed(opts))({ pub: p, verification }),
      e => e.status === 422 && e.code === 'GITHUB_TAG_MISMATCH', name);
  }
  // tag API障害は503
  await assert.rejects(verify(async url => url.includes('/git/') ? new Response('x', { status: 500 }) : json(ghRelease()))({ pub, verification }),
    e => e.status === 503);
});

test('github-verify: configはtoken/repository両方必須', () => {
  assert.equal(githubVerifierConfig({}), null);
  assert.equal(githubVerifierConfig({ MCS_GITHUB_API_TOKEN: 'tok' }), null);
  assert.equal(githubVerifierConfig({ MCS_GITHUB_API_TOKEN: 'tok', MCS_GITHUB_REPOSITORY: 'bad repo' }), null);
  assert.deepEqual(githubVerifierConfig({ MCS_GITHUB_API_TOKEN: 'synthetic-token', MCS_GITHUB_REPOSITORY: 'o/r' }),
    { token: 'synthetic-token', repository: 'o/r' });
});
