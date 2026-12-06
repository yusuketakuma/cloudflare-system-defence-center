import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { fleetDatabase, NOW } from './support.js';
import { digest } from '../src/security.js';
import { AutoRepository } from '../fleet/releases/auto/repository.js';
import { registerObjectManifest, putObjectChunk, verifyObject, Sha256 } from '../fleet/releases/auto/artifact-store.js';

const sql = n => readFileSync(new URL('../fleet/migrations/' + n, import.meta.url), 'utf8');
const H = 'a'.repeat(64);
const PUB = crypto.randomUUID();
const OBJ_SHA = 'b'.repeat(64);
const uuid = () => crypto.randomUUID();

function memStore() {
  const data = new Map();
  return { data, async get(k) { return data.get(k) ?? null; }, async put(k, b) { data.set(k, b); } };
}

function setup(t) {
  const db = fleetDatabase(); t.after(() => db.close());
  for (const m of ['0020_mcs_auto_foundation.sql', '0021_mcs_auto_rollout.sql', '0022_mcs_auto_enrollment_profile.sql', '0023_mcs_auto_policy_admin.sql', '0025_mcs_auto_publication_request.sql']) db.sqlite.exec(sql(m));
  const repo = new AutoRepository(db, () => NOW, { tenant: 'self' });
  db.sqlite.prepare(`INSERT INTO mcs_auto_publications(publication_id,product,trust_domain,environment,stream_id,repo_id,tag,tag_oid,source_commit,
    request_id,request_hash,publisher_policy_sha256,publisher_identity,acceptance_sha256,phase,revision,fencing_token,code_seq,
    core_digest,target_digest,asset_set_sha256,github_release_id,lease_expires_at,created_at,updated_at)
    VALUES(?, 'hermes-mcs','td','synthetic','st',1,'v3.0.0', ?,?,?,?,?,?,?,?,?,?,?,?,?,?, NULL,?,?,?)`)
    .run(PUB, 'c'.repeat(40), 'd'.repeat(40), uuid(), H, H, 'publisher-test', H, 'reserved', 3, 7, 1, H, H, H, NOW + 3600000, NOW, NOW);
  return { db, repo, store: memStore() };
}

async function manifestFor(chunkBytes, { size = chunkBytes.length, sha = null } = {}) {
  const chunkSha = await digest(chunkBytes);
  const objSha = sha ?? await digest(chunkBytes);
  return {
    request: {
      schema_version: 'mcs.object-manifest-request.v3', request_id: uuid(), publication_id: PUB,
      expected_revision: 3, fencing_token: 7, sha256: objSha, size,
      content_type: 'application/octet-stream',
      chunks: [{ index: 0, sha256: chunkSha, size: chunkBytes.length }],
    },
    chunkBytes, chunkSha, objSha,
  };
}

test('Sha256 incremental実装が標準vectorと一致する', async () => {
  const enc = new TextEncoder();
  const h1 = new Sha256(); h1.update(enc.encode('abc')); assert.equal(h1.finish(), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  const h2 = new Sha256(); h2.update(new Uint8Array(0)); assert.equal(h2.finish(), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  const big = new Uint8Array(randomBytes(1024 * 1024));
  const h3 = new Sha256(); h3.update(big); h3.update(big);
  assert.equal(h3.finish(), await digest(new Uint8Array([...big, ...big])));
});

test('artifact flow: manifest→chunk PUT→verify でobjectがreadyになる', async t => {
  const x = setup(t);
  const payload = crypto.getRandomValues(new Uint8Array(4096));
  const { request, chunkBytes, objSha } = await manifestFor(payload);
  const m = await registerObjectManifest(request, { repo: x.repo, now: NOW, publisherIdentity: 'publisher-test' });
  assert.equal(m.state, 'manifest_fixed'); assert.equal(m.manifest_sha256.length, 64);
  // 同一manifest再送はdedupe replay
  const m2 = await registerObjectManifest(request, { repo: x.repo, now: NOW, publisherIdentity: 'publisher-test' });
  assert.equal(m2.manifest_sha256, m.manifest_sha256);
  const put = await putObjectChunk(
    { publicationId: PUB, objectSha256: objSha, index: 0, manifestSha256: m.manifest_sha256, fencingToken: 7, requestId: uuid() },
    chunkBytes, { repo: x.repo, store: x.store, now: NOW, publisherIdentity: 'publisher-test' });
  assert.equal(put.state, 'chunks_incomplete');
  assert.equal(x.store.data.size, 1);
  const v = await verifyObject(
    { schema_version: 'mcs.object-verify-request.v3', request_id: uuid(), publication_id: PUB,
      expected_revision: 3, fencing_token: 7, manifest_sha256: m.manifest_sha256 },
    { repo: x.repo, store: x.store, now: NOW, publisherIdentity: 'publisher-test' });
  assert.equal(v.state, 'ready');
  const pub = x.db.sqlite.prepare('SELECT phase,revision FROM mcs_auto_publications').get();
  assert.equal(pub.phase, 'reserved'); assert.equal(pub.revision, 3);
  assert.equal(x.db.sqlite.prepare('SELECT status FROM mcs_auto_objects').get().status, 'ready');
  // 再verifyは冪等
  const v2 = await verifyObject(
    { schema_version: 'mcs.object-verify-request.v3', request_id: uuid(), publication_id: PUB,
      expected_revision: 3, fencing_token: 7, manifest_sha256: m.manifest_sha256 },
    { repo: x.repo, store: x.store, now: NOW, publisherIdentity: 'publisher-test' });
  assert.equal(v2.state, 'ready');
});

test('artifact APIsは予約したpublisher identity以外を拒否する', async t => {
  const x = setup(t);
  const payload = crypto.getRandomValues(new Uint8Array(128));
  const { request, chunkBytes, objSha } = await manifestFor(payload);
  await assert.rejects(registerObjectManifest(request, { repo: x.repo, now: NOW, publisherIdentity: 'other-publisher' }),
    e => e.status === 403);
  const m = await registerObjectManifest(request, { repo: x.repo, now: NOW, publisherIdentity: 'publisher-test' });
  const chunkArgs = { publicationId: PUB, objectSha256: objSha, index: 0, manifestSha256: m.manifest_sha256, fencingToken: 7, requestId: uuid() };
  await assert.rejects(putObjectChunk(chunkArgs, chunkBytes,
    { repo: x.repo, store: x.store, now: NOW, publisherIdentity: 'other-publisher' }), e => e.status === 403);
  await assert.rejects(verifyObject({ schema_version: 'mcs.object-verify-request.v3', request_id: uuid(), publication_id: PUB,
    expected_revision: 3, fencing_token: 7, manifest_sha256: m.manifest_sha256 },
    { repo: x.repo, store: x.store, now: NOW, publisherIdentity: 'other-publisher' }), e => e.status === 403);
});

test('artifact flow: raw R2形状のstore.get(R2ObjectBody相当)でもverifyが通る', async t => {
  const x = setup(t);
  const payload = crypto.getRandomValues(new Uint8Array(4096));
  const { request, chunkBytes, objSha } = await manifestFor(payload);
  const m = await registerObjectManifest(request, { repo: x.repo, now: NOW, publisherIdentity: 'publisher-test' });
  // wrangler例が想定するraw R2 binding: getは{size,arrayBuffer}を返しbytesを直接返さない
  const r2 = { data: x.store.data,
    async get(k) { const b = x.store.data.get(k); return b == null ? null : { size: b.length, arrayBuffer: async () => b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) }; },
    async put(k, b) { x.store.data.set(k, b); } };
  await putObjectChunk(
    { publicationId: PUB, objectSha256: objSha, index: 0, manifestSha256: m.manifest_sha256, fencingToken: 7, requestId: uuid() },
    chunkBytes, { repo: x.repo, store: r2, now: NOW, publisherIdentity: 'publisher-test' });
  const v = await verifyObject(
    { schema_version: 'mcs.object-verify-request.v3', request_id: uuid(), publication_id: PUB,
      expected_revision: 3, fencing_token: 7, manifest_sha256: m.manifest_sha256 },
    { repo: x.repo, store: r2, now: NOW, publisherIdentity: 'publisher-test' });
  assert.equal(v.state, 'ready');
});

test('artifact negatives: fencing不一致・chunk hash/size不一致・未upload verify・layout違反を拒否', async t => {
  const x = setup(t);
  const payload = crypto.getRandomValues(new Uint8Array(2048));
  const { request, chunkBytes, objSha } = await manifestFor(payload);
  const m = await registerObjectManifest(request, { repo: x.repo, now: NOW, publisherIdentity: 'publisher-test' });
  // fencing token違い
  await assert.rejects(registerObjectManifest({ ...request, request_id: uuid(), fencing_token: 8 }, { repo: x.repo, now: NOW, publisherIdentity: 'publisher-test' }), e => e.status === 409);
  // chunk hash不一致のbytes
  await assert.rejects(putObjectChunk(
    { publicationId: PUB, objectSha256: objSha, index: 0, manifestSha256: m.manifest_sha256, fencingToken: 7, requestId: uuid() },
    crypto.getRandomValues(new Uint8Array(2048)), { repo: x.repo, store: x.store, now: NOW, publisherIdentity: 'publisher-test' }), e => e.status === 409);
  // size不一致
  await assert.rejects(putObjectChunk(
    { publicationId: PUB, objectSha256: objSha, index: 0, manifestSha256: m.manifest_sha256, fencingToken: 7, requestId: uuid() },
    payload.slice(0, 1024), { repo: x.repo, store: x.store, now: NOW, publisherIdentity: 'publisher-test' }), e => e.status === 409);
  // chunk未uploadでverify
  await assert.rejects(verifyObject(
    { schema_version: 'mcs.object-verify-request.v3', request_id: uuid(), publication_id: PUB,
      expected_revision: 3, fencing_token: 7, manifest_sha256: m.manifest_sha256 },
    { repo: x.repo, store: x.store, now: NOW, publisherIdentity: 'publisher-test' }), e => e.status === 409);
  // layout違反: chunk合計!=size
  const bad = { ...request, request_id: uuid(), size: request.size + 1 };
  await assert.rejects(registerObjectManifest(bad, { repo: x.repo, now: NOW, publisherIdentity: 'publisher-test' }), e => e.status === 400);
  // 正常PUT→verify
  await putObjectChunk(
    { publicationId: PUB, objectSha256: objSha, index: 0, manifestSha256: m.manifest_sha256, fencingToken: 7, requestId: uuid() },
    chunkBytes, { repo: x.repo, store: x.store, now: NOW, publisherIdentity: 'publisher-test' });
  const v = await verifyObject(
    { schema_version: 'mcs.object-verify-request.v3', request_id: uuid(), publication_id: PUB,
      expected_revision: 3, fencing_token: 7, manifest_sha256: m.manifest_sha256 },
    { repo: x.repo, store: x.store, now: NOW, publisherIdentity: 'publisher-test' });
  assert.equal(v.state, 'ready');
});

// AT141: chunk PUTはobject store書込み→D1 guard付きCASの順。
// store.put成功後にD1 commitが失敗してもorphan objectが残るだけで、
// uploaded=0のままなのでverifyはCHUNKS_INCOMPLETEで拒否し採用しない。
// retryは同一keyへ同一bytesを書き直して冪等に収束する。
test('AT141: chunk PUT後のD1 commit失敗はorphanを残すが採用せずretryで収束', async t => {
  const x = setup(t);
  const payload = crypto.getRandomValues(new Uint8Array(4096));
  const { request, chunkBytes, objSha } = await manifestFor(payload);
  const m = await registerObjectManifest(request, { repo: x.repo, now: NOW, publisherIdentity: 'publisher-test' });
  const args = { publicationId: PUB, objectSha256: objSha, index: 0, manifestSha256: m.manifest_sha256, fencingToken: 7, requestId: uuid() };
  // object store書込み後のD1 CASを失敗させる
  x.db.failSQL = /UPDATE mcs_auto_chunks SET uploaded=1/;
  await assert.rejects(() => putObjectChunk(args, chunkBytes, { repo: x.repo, store: x.store, now: NOW, publisherIdentity: 'publisher-test' }), /SYNTHETIC_DB_FAILURE/);
  // orphan: storeにはbytesがあるがD1側はuploaded=0
  assert.equal(x.store.data.size, 1);
  assert.equal(x.db.sqlite.prepare('SELECT uploaded FROM mcs_auto_chunks').get().uploaded, 0);
  // verifyはD1行だけを見るためorphanを採用せず拒否
  await assert.rejects(() => verifyObject(
    { schema_version: 'mcs.object-verify-request.v3', request_id: uuid(), publication_id: PUB,
      expected_revision: 3, fencing_token: 7, manifest_sha256: m.manifest_sha256 },
    { repo: x.repo, store: x.store, now: NOW, publisherIdentity: 'publisher-test' }), /CHUNKS_INCOMPLETE/);
  // retry: 同一keyへ同一bytesを再putしD1 CASが成功する
  const put2 = await putObjectChunk(args, chunkBytes, { repo: x.repo, store: x.store, now: NOW, publisherIdentity: 'publisher-test' });
  assert.equal(put2.state, 'chunks_incomplete');
  assert.equal(x.store.data.size, 1);
  assert.equal(x.db.sqlite.prepare('SELECT uploaded FROM mcs_auto_chunks').get().uploaded, 1);
  const v = await verifyObject(
    { schema_version: 'mcs.object-verify-request.v3', request_id: uuid(), publication_id: PUB,
      expected_revision: 3, fencing_token: 7, manifest_sha256: m.manifest_sha256 },
    { repo: x.repo, store: x.store, now: NOW, publisherIdentity: 'publisher-test' });
  assert.equal(v.state, 'ready');
});
