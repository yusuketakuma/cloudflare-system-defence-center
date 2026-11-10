import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fleetDatabase, NOW } from './support.js';
import { AutoRepository } from '../fleet/releases/auto/repository.js';
import { reservePublication, PUBLICATION_LEASE_MS } from '../fleet/releases/auto/publication.js';

const sql = n => readFileSync(new URL('../fleet/migrations/' + n, import.meta.url), 'utf8');
const H = 'a'.repeat(64);
const STREAM = { product: 'hermes-mcs', trust_domain: 'td', environment: 'synthetic', stream_id: 'st' };
const OPTS = { now: NOW, stream: STREAM, publisherIdentity: 'publisher-test' };

function setup(t) {
  const db = fleetDatabase(); t.after(() => db.close());
  for (const m of ['0020_mcs_auto_foundation.sql', '0021_mcs_auto_rollout.sql', '0022_mcs_auto_enrollment_profile.sql', '0023_mcs_auto_policy_admin.sql', '0025_mcs_auto_publication_request.sql']) db.sqlite.exec(sql(m));
  return { db, repo: new AutoRepository(db, () => NOW, { tenant: 'self' }) };
}

function buildRequest(over = {}) {
  return {
    schema_version: 'mcs.build-request.v3', request_id: H,
    source: { repository_id: 1429562320, repository_owner_id: 7, tag: 'v3.1.0',
      tag_oid: 'c'.repeat(40), commit: 'd'.repeat(40), main_snapshot_sha: 'e'.repeat(40) },
    acceptance_id: crypto.randomUUID(), acceptance_sha256: H,
    upstream_run_id: null, upstream_run_attempt: null,
    publisher_source_commit: 'f'.repeat(40), publisher_policy_sha256: H,
    created_at: NOW, ...over,
  };
}

test('reserve: stream未作成→code_seq=1/fencing=1で予約、同一requestは冪等replay', async t => {
  const x = setup(t);
  const req = buildRequest();
  const r1 = await reservePublication(req, { repo: x.repo, ...OPTS });
  assert.equal(r1.schema_version, 'mcs.publication-reservation.v3');
  assert.equal(r1.code_seq, 1); assert.equal(r1.fencing_token, 1); assert.equal(r1.revision, 1);
  assert.equal(r1.issued_at, NOW); assert.equal(r1.expires_at, NOW + PUBLICATION_LEASE_MS);
  const r2 = await reservePublication(req, { repo: x.repo, ...OPTS });
  assert.deepEqual(r2, r1);
  const pub = x.db.sqlite.prepare('SELECT * FROM mcs_auto_publications').get();
  assert.equal(pub.phase, 'reserved'); assert.equal(pub.request_hash.length, 64);
  assert.equal(x.db.sqlite.prepare('SELECT next_code_seq,highest_reserved FROM mcs_auto_streams').get().next_code_seq, 2);
});

test('reserve: 既存stream→seq/fencing増分、同tag別requestは409、upstream run両nullのみ許可', async t => {
  const x = setup(t);
  const r1 = await reservePublication(buildRequest(), { repo: x.repo, ...OPTS });
  const req2 = buildRequest({ request_id: 'b'.repeat(64),
    source: { repository_id: 1429562320, repository_owner_id: 7, tag: 'v3.2.0',
      tag_oid: '1'.repeat(40), commit: '2'.repeat(40), main_snapshot_sha: '3'.repeat(40) } });
  const r2 = await reservePublication(req2, { repo: x.repo, ...OPTS });
  assert.equal(r2.code_seq, 2); assert.equal(r2.fencing_token, 2); assert.notEqual(r2.publication_id, r1.publication_id);
  // 同tag・別request → UNIQUE(repo_id,tag)で拒否
  const req3 = buildRequest({ request_id: 'c'.repeat(64) });
  await assert.rejects(reservePublication(req3, { repo: x.repo, ...OPTS }), e => e.status === 409);
  // upstream_run_idだけ指定は契約違反
  const req4 = buildRequest({ request_id: 'd'.repeat(64), upstream_run_id: 5,
    source: { ...req2.source, tag: 'v3.3.0' } });
  await assert.rejects(reservePublication(req4, { repo: x.repo, ...OPTS }), e => e.status === 400);
});
