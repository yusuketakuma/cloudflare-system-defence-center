import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fleetDatabase, NOW, fleetEnv } from './support.js';
import { digest } from '../src/security.js';
import { createPublicationBroker } from '../fleet/releases/auto/publication-broker.js';

const sql = n => readFileSync(new URL('../fleet/migrations/' + n, import.meta.url), 'utf8');
const H = 'a'.repeat(64);
const CLOSURE = 'c'.repeat(64);
const WORKFLOW_SHA = 'a'.repeat(40);
const b64u = b => btoa(String.fromCharCode(...b)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const uuid = () => crypto.randomUUID();
const STREAM = { product: 'hermes-mcs', trust_domain: 'td', environment: 'synthetic', stream_id: 'st' };

function memStore() {
  const data = new Map();
  return { data, async get(k) { return data.get(k) ?? null; }, async put(k, b) { data.set(k, b); } };
}

async function oidcFixture() {
  const pair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const jwk = { ...(await crypto.subtle.exportKey('jwk', pair.publicKey)), kid: 'pub-kid', alg: 'RS256', use: 'sig' };
  const claims = {
    iss: 'https://token.actions.githubusercontent.com', aud: 'csdc-publisher',
    repository_id: '12345', repository_owner_id: '678',
    workflow_ref: 'owner/repo/.github/workflows/release.yml@refs/heads/main',
    workflow_sha: WORKFLOW_SHA, run_id: '999', run_attempt: '1',
    event_name: 'workflow_dispatch', ref: 'refs/heads/main',
    environment: 'mcs-release-publish', runner_environment: 'github-hosted',
    iat: Math.floor(NOW / 1000) - 10, nbf: Math.floor(NOW / 1000) - 10,
    exp: Math.floor(NOW / 1000) + 300,
  };
  const token = async (over = {}) => {
    const payload = { ...claims, jti: uuid(), ...over };
    const data = b64u(new TextEncoder().encode(JSON.stringify({ alg: 'RS256', kid: 'pub-kid', typ: 'JWT' }))) + '.'
      + b64u(new TextEncoder().encode(JSON.stringify(payload)));
    const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', pair.privateKey, new TextEncoder().encode(data));
    return data + '.' + b64u(new Uint8Array(sig));
  };
  const fetcher = async () => new Response(JSON.stringify({ keys: [jwk] }), { status: 200 });
  return { token, fetcher };
}

async function setup(t, { flags = true } = {}) {
  const db = fleetDatabase(); t.after(() => db.close());
  for (const m of ['0020_mcs_auto_foundation.sql', '0021_mcs_auto_rollout.sql', '0022_mcs_auto_enrollment_profile.sql',
    '0023_mcs_auto_policy_admin.sql', '0025_mcs_auto_publication_request.sql', '0027_mcs_auto_publication_finalize.sql',
    '0031_mcs_auto_oidc_jti.sql']) db.sqlite.exec(sql(m));
  const oidc = await oidcFixture();
  const store = memStore();
  const env = { ...fleetEnv(db), SUPPORT_HOST: 'support.invalid', SUPPORT_ENABLED: 'true', RELEASE_ENABLED: 'true',
    MCS_AUTO_OBJECT_STORE: store,
    MCS_PUBLISHER_REPOSITORY_ID: '12345', MCS_PUBLISHER_OWNER_ID: '678', MCS_PUBLISHER_OIDC_AUDIENCE: 'csdc-publisher',
    MCS_PUBLISHER_WORKFLOW_CLOSURE_SHA256: CLOSURE,
    MCS_PUBLISHER_STREAM: JSON.stringify(STREAM),
    MCS_PUBLISHER_WORKFLOW_MAP: JSON.stringify({ [WORKFLOW_SHA]: CLOSURE }) };
  if (!flags) { env.MCS_PUBLICATION_ENABLED = 'false'; } else env.MCS_PUBLICATION_ENABLED = 'true';
  const broker = createPublicationBroker(() => NOW, { fetcher: oidc.fetcher });
  const hit = async (path, body, { method = 'POST', token, headers = {} } = {}) =>
    broker.fetch(new Request('https://support.invalid' + path, {
      method, headers: { ...(token ? { authorization: 'Bearer ' + token } : {}), 'content-type': 'application/json', ...headers },
      body: method === 'PUT' ? body : JSON.stringify(body ?? {}),
    }), env);
  return { db, env, broker, hit, oidc, store };
}

function buildRequest(over = {}) {
  return {
    schema_version: 'mcs.build-request.v3', request_id: H,
    source: { repository_id: 12345, repository_owner_id: 678, tag: 'v3.1.0',
      tag_oid: 'c'.repeat(40), commit: 'd'.repeat(40), main_snapshot_sha: 'e'.repeat(40) },
    acceptance_id: uuid(), acceptance_sha256: H,
    upstream_run_id: null, upstream_run_attempt: null,
    publisher_source_commit: 'f'.repeat(40), publisher_policy_sha256: H,
    created_at: NOW, ...over,
  };
}

test('publication broker: flag OFFは404、OIDC不正は401、正当reserveは200でjti冪等を守る', async t => {
  const off = await setup(t, { flags: false });
  assert.equal((await off.hit('/v3/mcs/publications/reserve', buildRequest(), { token: await off.oidc.token() })).status, 404);
  const x = await setup(t);
  // token無し/不正は401
  assert.equal((await x.hit('/v3/mcs/publications/reserve', buildRequest())).status, 401);
  assert.equal((await x.hit('/v3/mcs/publications/reserve', buildRequest(), { token: 'a.b.c' })).status, 401);
  // 正当reserve
  const req = buildRequest();
  const res = await x.hit('/v3/mcs/publications/reserve', req, { token: await x.oidc.token() });
  assert.equal(res.status, 200);
  const r1 = await res.json();
  assert.equal(r1.schema_version, 'mcs.publication-reservation.v3');
  assert.equal(r1.code_seq, 1); assert.equal(r1.fencing_token, 1);
  // 同request別token(jti別)はhandler dedupeで同reservation
  const res2 = await x.hit('/v3/mcs/publications/reserve', req, { token: await x.oidc.token() });
  assert.deepEqual(await res2.json(), r1);
  // 同jti+別bodyはOIDC_REPLAY 409
  const shared = await x.oidc.token({ jti: 'fixed-jti' });
  await x.hit('/v3/mcs/publications/reserve', buildRequest({ request_id: 'b'.repeat(64) }), { token: shared });
  const conflict = await x.hit('/v3/mcs/publications/reserve', buildRequest({ request_id: 'c'.repeat(64) }), { token: shared });
  assert.equal(conflict.status, 409);
  assert.equal((await conflict.json()).code, 'OIDC_REPLAY');
});

test('publication broker: manifest→chunk PUT→verifyがOIDC経路で完結しfinalizeはmaterials未配線でfail-closed', async t => {
  const x = await setup(t);
  const r = await (await x.hit('/v3/mcs/publications/reserve', buildRequest(), { token: await x.oidc.token() })).json();
  const pubId = r.publication_id;
  const payload = crypto.getRandomValues(new Uint8Array(2048));
  const objSha = await digest(payload), chunkSha = await digest(payload);
  const manifest = {
    schema_version: 'mcs.object-manifest-request.v3', request_id: uuid(), publication_id: pubId,
    expected_revision: r.revision, fencing_token: r.fencing_token, sha256: objSha, size: payload.length,
    content_type: 'application/octet-stream', chunks: [{ index: 0, sha256: chunkSha, size: payload.length }],
  };
  const m = await x.hit('/v3/mcs/publications/object-manifests', manifest, { token: await x.oidc.token() });
  assert.equal(m.status, 200);
  const mRes = await m.json();
  assert.equal(mRes.state, 'manifest_fixed');
  // chunk PUT: path index + 4 headers固定
  const putPath = `/v3/mcs/publications/objects/${objSha}/chunks/0`;
  const put = await x.hit(putPath, payload, { method: 'PUT', token: await x.oidc.token(), headers: {
    'x-mcs-request-id': uuid(), 'x-mcs-publication-id': pubId, 'x-mcs-fencing-token': String(r.fencing_token),
    'x-mcs-object-manifest-sha256': mRes.manifest_sha256 } });
  assert.equal(put.status, 200);
  assert.equal((await put.json()).state, 'chunks_incomplete');
  const verify = {
    schema_version: 'mcs.object-verify-request.v3', request_id: uuid(), publication_id: pubId,
    expected_revision: r.revision, fencing_token: r.fencing_token, manifest_sha256: mRes.manifest_sha256,
  };
  const v = await x.hit('/v3/mcs/publications/objects/verify', verify, { token: await x.oidc.token() });
  assert.equal(v.status, 200);
  assert.equal((await v.json()).state, 'ready');
  // finalize routeは結線済みだがresolver未配線でfail-closed(200以外)
  const fin = await x.hit('/v3/mcs/publications/finalize', {}, { token: await x.oidc.token() });
  assert.ok(fin.status === 400 || fin.status === 503, `finalize status ${fin.status}`);
  assert.notEqual(fin.status, 404);
  assert.notEqual(fin.status, 401);
});

test('publication broker: content-lengthのないchunk PUTは上限を超えた時点で読取りを打ち切る', async t => {
  const x = await setup(t);
  const piece = new Uint8Array(1048576); let sent = 0, cancelled = false;
  const body = new ReadableStream({ pull(c) { if (sent >= 24 * piece.length) return c.close(); sent += piece.length; c.enqueue(piece); }, cancel() { cancelled = true; } }, { highWaterMark: 0 });
  const r = await x.broker.fetch(new Request(`https://support.invalid/v3/mcs/publications/objects/${'a'.repeat(64)}/chunks/0`, {
    method: 'PUT', body, duplex: 'half', headers: { authorization: 'Bearer ' + await x.oidc.token(),
      'x-mcs-request-id': uuid(), 'x-mcs-publication-id': uuid(), 'x-mcs-fencing-token': '1', 'x-mcs-object-manifest-sha256': 'b'.repeat(64) } }), x.env);
  assert.equal(r.status, 413);
  assert.equal((await r.json()).code, 'CHUNK_SIZE');
  assert.ok(cancelled, 'the unbounded body must be cancelled');
  assert.ok(sent <= 18 * 1048576, `read ${sent} bytes past the 16 MiB cap`);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM mcs_auto_oidc_jti').get().n, 0);
});
