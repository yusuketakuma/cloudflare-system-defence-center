import { HttpError, digest } from '../../../src/security.js';
import { hashAutoV3, parseAutoInput, canonicalAuto, validateAutoValue } from './contracts.js';
import { autoAttemptId } from './repository.js';

// CEN09: 固定16MiB content-addressed chunkのmanifest固定・PUT・検証。
// chunk bytesは注入されたobject store(R2相当)へ置き、D1はmanifest/chunk台帳だけを持つ。
// publisher経路はtenant非依存のglobal tableのためcommit tenantは'self'を使う。
const check = (ok, status = 400, code = 'CONTRACT_INVALID') => { if (!ok) throw new HttpError(status, code); };
export const CHUNK_BYTES = 16777216, MAX_CHUNKS = 16, MAX_OBJECT_BYTES = 268435456;
export const r2Key = (publicationId, objectSha, index, chunkSha) =>
  `mcs-auto/v3/${publicationId}/${objectSha}/${index}-${chunkSha}`;

/** store.getの戻り値をbytesへ正規化する。byte store/mockとraw R2 binding(R2ObjectBody)の両方を受ける。 */
export async function objectBytes(value) {
  if (value == null) return null;
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (typeof value.arrayBuffer === 'function') return new Uint8Array(await value.arrayBuffer());
  return null;
}

const objectRow = (repo, publicationId, objectSha) => repo.db.prepare(
  'SELECT * FROM mcs_auto_objects WHERE publication_id=? AND object_sha256=?').bind(publicationId, objectSha).first();
const chunkRows = (repo, publicationId, objectSha) => repo.db.prepare(
  'SELECT * FROM mcs_auto_chunks WHERE publication_id=? AND object_sha256=? ORDER BY chunk_index').bind(publicationId, objectSha).all().then(r => r.results);
const publication = (repo, id) => repo.db.prepare('SELECT * FROM mcs_auto_publications WHERE publication_id=?').bind(id).first();

function receipt(request, publicationId, manifestSha, objectSha, size, state, now) {
  return { schema_version: 'mcs.object-receipt.v3', request_id: request.request_id, publication_id: publicationId,
    manifest_sha256: manifestSha, sha256: objectSha, size, state, accepted_at: now };
}

function chunkSpec(request) {
  const chunks = [...request.chunks].sort((a, b) => a.index - b.index);
  check(chunks.length >= 1 && chunks.length <= MAX_CHUNKS
    && chunks.every((c, i) => c.index === i), 400, 'CHUNK_LAYOUT');
  const total = chunks.reduce((n, c) => n + c.size, 0);
  check(total === request.size && total <= MAX_OBJECT_BYTES
    && chunks.every((c, i) => c.size <= CHUNK_BYTES && (i < chunks.length - 1 ? c.size === CHUNK_BYTES : true)),
    400, 'CHUNK_LAYOUT');
  return chunks;
}

/** POST /v3/mcs/publications/object-manifests: 全体hash/size/順序付きchunkを一度だけ固定する。 */
export async function registerObjectManifest(body, { repo, now, publisherIdentity }) {
  const request = parseAutoInput(body, { definition: 'ObjectManifestRequest' });
  const chunks = chunkSpec(request);
  const manifestSha = await hashAutoV3('object-manifest', request);
  const pub = await publication(repo, request.publication_id);
  check(pub && pub.publisher_identity === publisherIdentity, 403, 'PUBLISHER_OIDC_DENIED');
  check(pub.fencing_token === request.fencing_token, 409, 'FENCING_CONFLICT');
  // objectはcontent-addressedなので、request_idが変わったretryでも既存の同じ
  // object_sha256を再利用する。finalize後のphase遷移済みpublicationでも、
  // 新規writeを伴わない同bytesの再照合は冪等に成功させる。
  const existingObject = await objectRow(repo, request.publication_id, request.sha256);
  if (existingObject) {
    check(existingObject.size === request.size, 409, 'OBJECT_CONFLICT');
    return receipt(request, request.publication_id, existingObject.manifest_sha256,
      existingObject.object_sha256, existingObject.size,
      existingObject.status === 'ready' ? 'ready' : 'chunks_incomplete', now);
  }
  check(pub && pub.phase === 'reserved' && pub.fencing_token === request.fencing_token
    && pub.revision === request.expected_revision && pub.lease_expires_at > now, 409, 'FENCING_CONFLICT');
  const prior = await repo.db.prepare('SELECT * FROM mcs_auto_objects WHERE publication_id=? AND manifest_sha256=?')
    .bind(request.publication_id, manifestSha).first();
  if (prior) {
    check(prior.object_sha256 === request.sha256 && prior.size === request.size, 409, 'MANIFEST_CONFLICT');
    return receipt(request, request.publication_id, manifestSha, prior.object_sha256, prior.size,
      prior.status === 'ready' ? 'ready' : 'chunks_incomplete', now);
  }
  const writes = [
    [`INSERT INTO mcs_auto_objects(publication_id,object_sha256,manifest_raw,manifest_sha256,size,status,revision,evidence_sha256,retention_class)
       SELECT ?,?,?,?,?, 'incomplete',1,NULL,'release' WHERE $COMMIT`,
      [request.publication_id, request.sha256, canonicalAuto(request, { definition: 'ObjectManifestRequest' }), manifestSha, request.size]],
    ...chunks.map(c => [`INSERT INTO mcs_auto_chunks(publication_id,object_sha256,chunk_index,chunk_sha256,size,r2_key,uploaded)
       SELECT ?,?,?,?,?,?,0 WHERE $COMMIT`,
      [request.publication_id, request.sha256, c.index, c.sha256, c.size, r2Key(request.publication_id, request.sha256, c.index, c.sha256)]]),
  ];
  const guard = `EXISTS(SELECT 1 FROM mcs_auto_publications WHERE publication_id=? AND fencing_token=? AND revision=? AND phase='reserved' AND lease_expires_at>$NOW)
    AND NOT EXISTS(SELECT 1 FROM mcs_auto_objects WHERE publication_id=? AND (object_sha256=? OR manifest_sha256=?))`;
  const guardArgs = [request.publication_id, request.fencing_token, request.expected_revision,
    request.publication_id, request.sha256, manifestSha];
  try {
    await repo.commit('self', autoAttemptId(), now, 'object_manifest', guard, guardArgs, writes, {});
  } catch (error) {
    const done = await repo.db.prepare('SELECT * FROM mcs_auto_objects WHERE publication_id=? AND manifest_sha256=?')
      .bind(request.publication_id, manifestSha).first();
    if (done) return receipt(request, request.publication_id, manifestSha, done.object_sha256, done.size,
      done.status === 'ready' ? 'ready' : 'chunks_incomplete', now);
    throw error;
  }
  return receipt(request, request.publication_id, manifestSha, request.sha256, request.size, 'manifest_fixed', now);
}

/** PUT /v3/mcs/publications/objects/{sha256}/chunks/{index}: 期待chunkだけを固定keyへ置く。 */
export async function putObjectChunk({ publicationId, objectSha256, index, manifestSha256, fencingToken, requestId }, bytes,
  { repo, store, now, publisherIdentity }) {
  check(Number.isSafeInteger(index) && index >= 0 && index <= 15, 400, 'CHUNK_INDEX');
  check(typeof requestId === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(requestId), 400, 'REQUEST_ID');
  check(bytes instanceof Uint8Array && bytes.length >= 1 && bytes.length <= CHUNK_BYTES, 413, 'CHUNK_SIZE');
  const obj = await objectRow(repo, publicationId, objectSha256);
  check(obj && obj.manifest_sha256 === manifestSha256, 404, 'OBJECT_NOT_FOUND');
  const pub = await publication(repo, publicationId);
  check(pub && pub.publisher_identity === publisherIdentity, 403, 'PUBLISHER_OIDC_DENIED');
  check(pub.fencing_token === fencingToken && pub.phase === 'reserved' && pub.lease_expires_at > now, 409, 'FENCING_CONFLICT');
  const manifest = JSON.parse(obj.manifest_raw);
  const spec = manifest.chunks.find(c => c.index === index);
  check(spec, 404, 'CHUNK_NOT_FOUND');
  check(bytes.length === spec.size, 409, 'CHUNK_SIZE_MISMATCH');
  const sha = await digest(bytes);
  check(sha === spec.sha256, 409, 'CHUNK_HASH_MISMATCH');
  const key = r2Key(publicationId, objectSha256, index, spec.sha256);
  const chunk = (await chunkRows(repo, publicationId, objectSha256)).find(c => c.chunk_index === index);
  check(chunk && chunk.r2_key === key, 409, 'CHUNK_CONFLICT');
  if (chunk.uploaded !== 1) {
    // TX順序: 遅いobject store書込みを先に行い、D1側はguard付きCASでuploaded=1へ進める。
    // commit失敗時のorphanはspec上許容(存在だけで採用しない)。
    await store.put(key, bytes, { sha256: spec.sha256 });
    const guard = `EXISTS(SELECT 1 FROM mcs_auto_publications WHERE publication_id=? AND fencing_token=? AND phase='reserved' AND lease_expires_at>$NOW)
      AND EXISTS(SELECT 1 FROM mcs_auto_chunks WHERE publication_id=? AND object_sha256=? AND chunk_index=? AND chunk_sha256=? AND uploaded=0)`;
    const guardArgs = [publicationId, fencingToken, publicationId, objectSha256, index, spec.sha256];
    await repo.commit('self', autoAttemptId(), now, 'object_chunk', guard, guardArgs,
      [[`UPDATE mcs_auto_chunks SET uploaded=1 WHERE publication_id=? AND object_sha256=? AND chunk_index=? AND chunk_sha256=? AND uploaded=0 AND $COMMIT`,
        [publicationId, objectSha256, index, spec.sha256]]], {});
  } else {
    const existing = await objectBytes(await store.get(key));
    check(existing && (await digest(existing)) === spec.sha256, 409, 'CHUNK_CONFLICT');
  }
  const objNow = await objectRow(repo, publicationId, objectSha256);
  return receipt({ request_id: requestId }, publicationId, objNow.manifest_sha256, objectSha256, objNow.size,
    objNow.status === 'ready' ? 'ready' : 'chunks_incomplete', now);
}

// Workers/D1双方で使える増分SHA-256(標準実装、外部依存なし)。
const K = new Uint32Array([
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
const rotr = (x, n) => (x >>> n) | (x << (32 - n));
export class Sha256 {
  constructor() { this.h = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]); this.buf = []; this.len = 0; }
  update(bytes) {
    this.len += bytes.length;
    for (const b of bytes) {
      this.buf.push(b);
      if (this.buf.length === 64) { this.block(this.buf); this.buf = []; }
    }
  }
  block(b) {
    const w = new Uint32Array(64);
    for (let i = 0; i < 16; i++) w[i] = (b[i * 4] << 24) | (b[i * 4 + 1] << 16) | (b[i * 4 + 2] << 8) | b[i * 4 + 3];
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b1, c, d, e, f, g, h] = this.h;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25), ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22), maj = (a & b1) ^ (a & c) ^ (b1 & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b1; b1 = a; a = (t1 + t2) >>> 0;
    }
    this.h[0] = (this.h[0] + a) >>> 0; this.h[1] = (this.h[1] + b1) >>> 0; this.h[2] = (this.h[2] + c) >>> 0; this.h[3] = (this.h[3] + d) >>> 0;
    this.h[4] = (this.h[4] + e) >>> 0; this.h[5] = (this.h[5] + f) >>> 0; this.h[6] = (this.h[6] + g) >>> 0; this.h[7] = (this.h[7] + h) >>> 0;
  }
  finish() {
    const bitLen = this.len * 8;
    this.update(new Uint8Array([0x80]));
    while (this.buf.length !== 56) this.update(new Uint8Array([0]));
    const tail = new Uint8Array(8);
    for (let i = 0; i < 8; i++) tail[7 - i] = (bitLen / 2 ** (8 * i)) & 0xff;
    for (const b of tail) { this.buf.push(b); if (this.buf.length === 64) { this.block(this.buf); this.buf = []; } }
    return [...this.h].map(x => x.toString(16).padStart(8, '0')).join('');
  }
}

/** POST /v3/mcs/publications/objects/verify: 保存chunkをindex順に読み全体hash/sizeを再計算してREADYへCAS。 */
export async function verifyObject(body, { repo, store, now, publisherIdentity }) {
  const request = parseAutoInput(body, { definition: 'ObjectVerifyRequest' });
  const obj = await repo.db.prepare('SELECT * FROM mcs_auto_objects WHERE publication_id=? AND manifest_sha256=?')
    .bind(request.publication_id, request.manifest_sha256).first();
  check(obj, 404, 'OBJECT_NOT_FOUND');
  const pub = await publication(repo, request.publication_id);
  check(pub && pub.publisher_identity === publisherIdentity, 403, 'PUBLISHER_OIDC_DENIED');
  if (obj.status === 'ready') {
    check(obj.evidence_sha256, 409, 'VERIFY_CONFLICT');
    return receipt(request, request.publication_id, request.manifest_sha256, obj.object_sha256, obj.size, 'ready', now);
  }
  check(pub.fencing_token === request.fencing_token && pub.revision === request.expected_revision
    && pub.phase === 'reserved' && pub.lease_expires_at > now, 409, 'FENCING_CONFLICT');
  const rows = await chunkRows(repo, request.publication_id, obj.object_sha256);
  const manifest = JSON.parse(obj.manifest_raw);
  check(rows.length === manifest.chunks.length && rows.every(c => c.uploaded === 1), 409, 'CHUNKS_INCOMPLETE');
  const hasher = new Sha256();
  let total = 0;
  for (const row of rows) {
    const bytes = await objectBytes(await store.get(row.r2_key));
    check(bytes && bytes.length === row.size, 409, 'CHUNK_MISSING');
    check((await digest(bytes)) === row.chunk_sha256, 409, 'CHUNK_HASH_MISMATCH');
    hasher.update(bytes); total += bytes.length;
  }
  const whole = hasher.finish();
  check(whole === obj.object_sha256 && total === obj.size, 409, 'OBJECT_HASH_MISMATCH');
  const evidenceSha = await hashAutoV3('object-evidence', { manifest_sha256: request.manifest_sha256, object_sha256: obj.object_sha256, size: total, chunks: rows.length });
  const guard = `EXISTS(SELECT 1 FROM mcs_auto_objects WHERE publication_id=? AND manifest_sha256=? AND status='incomplete')
    AND EXISTS(SELECT 1 FROM mcs_auto_publications WHERE publication_id=? AND fencing_token=? AND revision=? AND phase='reserved' AND lease_expires_at>$NOW)
    AND NOT EXISTS(SELECT 1 FROM mcs_auto_chunks WHERE publication_id=? AND object_sha256=? AND uploaded=0)`;
  const guardArgs = [request.publication_id, request.manifest_sha256, request.publication_id,
    request.fencing_token, request.expected_revision, request.publication_id, obj.object_sha256];
  await repo.commit('self', autoAttemptId(), now, 'object_verify', guard, guardArgs,
    [[`UPDATE mcs_auto_objects SET status='ready',evidence_sha256=?,revision=revision+1 WHERE publication_id=? AND object_sha256=? AND status='incomplete' AND $COMMIT`,
      [evidenceSha, request.publication_id, obj.object_sha256]]],
    {});
  return receipt(request, request.publication_id, request.manifest_sha256, obj.object_sha256, obj.size, 'ready', now);
}
