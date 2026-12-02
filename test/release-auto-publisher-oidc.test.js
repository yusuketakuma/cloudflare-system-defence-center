import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyPublisherOidc } from '../fleet/releases/auto/github-oidc.js';
import { digest } from '../src/security.js';

const NOW = 1760000000000;
const b64u = b => btoa(String.fromCharCode(...b)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const CLOSURE = 'c'.repeat(64);

async function fixture() {
  const pair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const jwk = { ...(await crypto.subtle.exportKey('jwk', pair.publicKey)), kid: 'test-kid', alg: 'RS256', use: 'sig' };
  const env = {
    MCS_PUBLISHER_REPOSITORY_ID: '12345', MCS_PUBLISHER_OWNER_ID: '678',
    MCS_PUBLISHER_OIDC_AUDIENCE: 'csdc-publisher', MCS_PUBLISHER_WORKFLOW_CLOSURE_SHA256: CLOSURE,
  };
  const claims = {
    iss: 'https://token.actions.githubusercontent.com', aud: 'csdc-publisher',
    repository_id: '12345', repository_owner_id: '678',
    workflow_ref: 'owner/repo/.github/workflows/release.yml@refs/heads/main',
    workflow_sha: 'a'.repeat(40), run_id: '999', run_attempt: '1',
    event_name: 'workflow_dispatch', ref: 'refs/heads/main',
    environment: 'mcs-release-publish', runner_environment: 'github-hosted',
    iat: Math.floor(NOW / 1000) - 10, nbf: Math.floor(NOW / 1000) - 10,
    exp: Math.floor(NOW / 1000) + 300, jti: 'jti-1',
  };
  const sign = async (header, payload) => {
    const data = b64u(new TextEncoder().encode(JSON.stringify(header))) + '.' + b64u(new TextEncoder().encode(JSON.stringify(payload)));
    const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', pair.privateKey, new TextEncoder().encode(data));
    return data + '.' + b64u(new Uint8Array(sig));
  };
  const token = (over = {}, head = {}) => sign({ alg: 'RS256', kid: 'test-kid', typ: 'JWT', ...head }, { ...claims, ...over });
  const fetcher = async () => new Response(JSON.stringify({ keys: [jwk] }), { status: 200 });
  const req = t => new Request('https://support.invalid/v3/mcs/publications/reserve', { method: 'POST', headers: { authorization: 'Bearer ' + t } });
  return { env, token, fetcher, req, claims };
}

test('oidc: 正当tokenはpublisher identityを返し、必須claim欠落・改竄・別repoを拒否する', async () => {
  const f = await fixture();
  const opts = { fetcher: f.fetcher, resolveWorkflowDigest: async () => CLOSURE };
  const ok = await verifyPublisherOidc(f.req(await f.token()), f.env, NOW, opts);
  assert.match(ok.publisherIdentity, /^[0-9a-f]{64}$/);
  assert.equal(ok.claims.run_id, '999');
  // claimを変えたtokenはfixture token()が正しく再署名する。別repo・改竄相当を含め拒否
  for (const over of [
    { repository_id: '999' }, { repository_id: '012345' },
    { iss: 'https://evil.example' }, { exp: Math.floor(NOW / 1000) - 1 },
    { environment: 'other' }, { ref: 'refs/heads/feature' },
    { runner_environment: 'self-hosted' }, { event_name: 'pull_request' },
    { repository_owner_id: '1' }, { aud: 'other-audience' },
  ]) {
    // claimを変えたtokenはfixture token()が正しく再署名する
    const t = await f.token(over);
    await assert.rejects(() => verifyPublisherOidc(f.req(t), f.env, NOW, opts), e => e.status === 401, JSON.stringify(over));
  }
  // 必須claim欠落
  for (const name of ['repository_id', 'workflow_sha', 'run_id', 'environment', 'runner_environment', 'event_name', 'ref']) {
    // overのundefinedでJSON.stringifyがkeyを落としclaim欠落になる
    const t = await f.token({ [name]: undefined });
    await assert.rejects(() => verifyPublisherOidc(f.req(t), f.env, NOW, opts), e => e.status === 401, name);
  }
});

test('oidc: 署名不正・alg違い・JWKS未取得・closure不一致・設定欠落を拒否する', async () => {
  const f = await fixture();
  const opts = { fetcher: f.fetcher, resolveWorkflowDigest: async () => CLOSURE };
  const good = await f.token();
  const parts = good.split('.');
  const badSig = parts[0] + '.' + parts[1] + '.' + b64u(new Uint8Array(256).fill(1));
  await assert.rejects(() => verifyPublisherOidc(f.req(badSig), f.env, NOW, opts), e => e.status === 401);
  const noneAlg = await f.token({}, { alg: 'none', kid: 'test-kid' });
  await assert.rejects(() => verifyPublisherOidc(f.req(noneAlg), f.env, NOW, opts), e => e.status === 401);
  // JWKS fetch失敗は503
  await assert.rejects(() => verifyPublisherOidc(f.req(good), f.env, NOW,
    { fetcher: async () => new Response('x', { status: 500 }), resolveWorkflowDigest: async () => CLOSURE }), e => e.status === 503);
  // closure不一致は401
  await assert.rejects(() => verifyPublisherOidc(f.req(good), f.env, NOW,
    { fetcher: f.fetcher, resolveWorkflowDigest: async () => 'd'.repeat(64) }), e => e.status === 401);
  // env設定欠落は503(fail-closed)
  for (const key of ['MCS_PUBLISHER_REPOSITORY_ID', 'MCS_PUBLISHER_OWNER_ID', 'MCS_PUBLISHER_OIDC_AUDIENCE', 'MCS_PUBLISHER_WORKFLOW_CLOSURE_SHA256']) {
    const env = { ...f.env }; delete env[key];
    await assert.rejects(() => verifyPublisherOidc(f.req(good), env, NOW, opts), e => e.status === 503, key);
  }
  // resolveWorkflowDigest未注入は503
  await assert.rejects(() => verifyPublisherOidc(f.req(good), f.env, NOW, { fetcher: f.fetcher }), e => e.status === 503);
  // Authorization header欠落/非Bearerは401
  await assert.rejects(() => verifyPublisherOidc(new Request('https://x.invalid/', { method: 'POST' }), f.env, NOW, opts), e => e.status === 401);
});

test('oidc: MCS_PUBLISHER_WORKFLOW_REFSを設定すると一致するworkflow_refだけを許可する', async () => {
  const f = await fixture();
  const opts = { fetcher: f.fetcher, resolveWorkflowDigest: async () => CLOSURE };
  const pinned = { ...f.env, MCS_PUBLISHER_WORKFLOW_REFS: 'owner/repo/.github/workflows/other.yml@refs/heads/main, ' + f.claims.workflow_ref };
  assert.equal((await verifyPublisherOidc(f.req(await f.token()), pinned, NOW, opts)).claims.workflow_ref, f.claims.workflow_ref);
  for (const workflow_ref of ['owner/repo/.github/workflows/side.yml@refs/heads/main', f.claims.workflow_ref + 'x', 'owner/repo/.github/workflows/release.yml@refs/heads/feature']) {
    const t = await f.token({ workflow_ref });
    await assert.rejects(() => verifyPublisherOidc(f.req(t), pinned, NOW, opts), e => e.status === 401, workflow_ref);
    // 未設定の環境は従来どおりworkflow_refを固定しない(既存配備を変えない)。
    assert.equal((await verifyPublisherOidc(f.req(t), f.env, NOW, opts)).claims.workflow_ref, workflow_ref);
  }
});
