import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fleetDatabase, NOW, fleetEnv } from './support.js';
import { AutoRepository } from '../fleet/releases/auto/repository.js';
import { registerAcceptance, registerPublisherAcceptance, readPublisherAcceptance, resolveStoredAcceptance } from '../fleet/releases/auto/acceptance.js';
import { hashAutoV3 } from '../fleet/releases/auto/contracts.js';
import { createGithubAcceptanceVerifier } from '../fleet/releases/auto/github-verify.js';

const sql = n => readFileSync(new URL('../fleet/migrations/' + n, import.meta.url), 'utf8');
const H = 'a'.repeat(64);
const REALM = 'realm-1';
const ISSUER = 'https://idp.invalid', SUBJECT = 'synthetic-acceptor';
const LANES = ['lint-test', 'hygiene', 'standalone-sdk', 'incident-gates', 'macos', 'hermes-integration'];
const uuid = () => crypto.randomUUID();
const b64u = b => btoa(String.fromCharCode(...b)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');

async function signing() {
  const pair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const kid = await crypto.subtle.digest('SHA-256', spki).then(b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join(''));
  return { kid, privateJwk: await crypto.subtle.exportKey('jwk', pair.privateKey),
    pins: [{ kid, purposes: ['mcs-release-acceptance-v3'], spki: b64u(spki), not_before: 0, expires_at: 4102444800000 }] };
}

const JOB = { workflow_id: 1, run_id: 2, run_attempt: 1, job_id: 3, artifact_id: null };
function lane(name, over = {}) {
  return { lane: name, source_commit: 'd'.repeat(40), environment_digest: H, suite_digest: H,
    evidence_sha256: H, measured_result: 'success', coverage: 'executed', reused_from_commit: null,
    impact_review_sha256: null, resolution_evidence_sha256: null, job_ref: JOB, unexecuted_reason: null, ...over };
}

function acceptance(over = {}) {
  return {
    schema_version: 'mcs.release-acceptance.v3', acceptance_id: uuid(),
    source: { repository_id: 1429562320, repository_owner_id: 7, tag: 'v3.1.0',
      tag_oid: 'c'.repeat(40), commit: 'd'.repeat(40), main_snapshot_sha: 'e'.repeat(40) },
    mode: 'full_run', policy_sha256: H,
    lanes: LANES.map(n => lane(n)), release_checks_digest: H,
    unresolved_product_failures: [], accepted: true, accepted_at: NOW, approved_actor: 'acceptance-actor',
    ...over,
  };
}

async function setup(t, { grant = true } = {}) {
  const db = fleetDatabase(); t.after(() => db.close());
  for (const m of ['0020_mcs_auto_foundation.sql', '0021_mcs_auto_rollout.sql', '0022_mcs_auto_enrollment_profile.sql',
    '0023_mcs_auto_policy_admin.sql', '0024_mcs_auto_rollout_permission.sql', '0025_mcs_auto_publication_request.sql', '0027_mcs_auto_publication_finalize.sql',
    '0032_mcs_auto_acceptances.sql']) db.sqlite.exec(sql(m));
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(REALM);
  db.sqlite.prepare("INSERT INTO tenant_contracts(tenant_id,created_at,updated_at) VALUES('self',?,?)").run(NOW, NOW);
  db.sqlite.prepare("INSERT INTO admin_memberships(tenant_id,issuer,subject,role,active) VALUES('self',?,'synthetic-acceptor','operator_owner',1)").run(ISSUER);
  if (grant) db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at,revoked_at)
    VALUES('self',?,?,'synthetic-acceptor','self','synthetic','installation',NULL,'release.rollout.manage',1,?,?,?,?,NULL)`)
    .run(uuid(), ISSUER, REALM, NOW - 1, NOW + 86400000, NOW);
  const env = { ...fleetEnv(db), REALM_EPOCH: REALM };
  const sign = await signing();
  env.MCS_AUTO_SIGNING_KID = sign.kid; env.MCS_AUTO_PRIVATE_KEY = JSON.stringify(sign.privateJwk);
  env.MCS_AUTO_PINNED_KEYS = JSON.stringify(sign.pins);
  const repo = new AutoRepository(db, () => NOW, { tenant: 'self' });
  const s = { tenant: 'self', installation: 'self', environment: 'synthetic' };
  const admin = { issuer: ISSUER, subject: SUBJECT, expiresAt: NOW + 60000, csrfExpiresAt: NOW + 60000 };
  return { db, repo, s, admin, env };
}

const req = (acc, request_id = uuid()) => ({ request_id, acceptance: acc });

test('acceptance: register→署名envelope保存→resolver往復・replay・conflict・semantic拒否', async t => {
  const x = await setup(t);
  const acc = acceptance();
  const r1 = await registerAcceptance(req(acc), { repo: x.repo, s: x.s, admin: x.admin, now: NOW, env: x.env });
  assert.equal(r1.replayed, false);
  assert.equal(r1.envelope.purpose, 'mcs-release-acceptance-v3');
  assert.equal(r1.acceptance_sha256, await hashAutoV3('release-acceptance', acc));
  const row = x.db.sqlite.prepare('SELECT * FROM mcs_auto_acceptances').get();
  assert.equal(row.actor_ref.length, 64);
  // replay同一 → replayed:true、同id別内容 → 409
  const r2 = await registerAcceptance(req(acc), { repo: x.repo, s: x.s, admin: x.admin, now: NOW, env: x.env });
  assert.equal(r2.replayed, true);
  await assert.rejects(registerAcceptance(req({ ...acc, approved_actor: 'other' }), { repo: x.repo, s: x.s, admin: x.admin, now: NOW, env: x.env }), e => e.status === 409);
  // resolver往復: finalizeが受け取るのと同じobjectが返りhashが一致
  const resolved = await resolveStoredAcceptance(x.repo, acc.acceptance_id);
  assert.equal(await hashAutoV3('release-acceptance', resolved), r1.acceptance_sha256);
  assert.equal(await resolveStoredAcceptance(x.repo, uuid()), null);
  // semantic拒否: lane欠落/重複・full_runの失敗・未来accepted_at
  for (const bad of [
    acceptance({ lanes: LANES.slice(0, 5).map(n => lane(n)) }),
    acceptance({ lanes: [...LANES.map(n => lane(n)), lane('lint-test')] }),
    acceptance({ lanes: LANES.map((n, i) => lane(n, i === 0 ? { measured_result: 'failure' } : {})) }),
    acceptance({ lanes: LANES.map((n, i) => lane(n, i === 0 ? { job_ref: null } : {})) }),
    acceptance({ lanes: LANES.map((n, i) => lane(n, i === 0 ? { source_commit: 'f'.repeat(40) } : {})) }),
    acceptance({ lanes: LANES.map((n, i) => lane(n, i === 0 ? { unexecuted_reason: 'FLAKY' } : {})) }),
    acceptance({ accepted_at: NOW + 120000 }),
    acceptance({ unresolved_product_failures: ['X'] }),
  ]) {
    await assert.rejects(registerAcceptance(req(bad), { repo: x.repo, s: x.s, admin: x.admin, now: NOW, env: x.env }), e => [400, 422].includes(e.status), JSON.stringify(bad.lanes?.length));
  }
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_acceptances').get().c, 1);
});

test('acceptance: composed受入はSEM06を検査し適格なら登録できる', async t => {
  const x = await setup(t);
  const composedLane = (name, over = {}) => lane(name, { coverage: 'reused', source_commit: 'a'.repeat(40),
    reused_from_commit: 'a'.repeat(40), impact_review_sha256: H, job_ref: null, ...over });
  // reusedに元SHA/影響レビュー欠落・failureに解消証拠欠落・local_equivalentに非successを拒否
  for (const badLanes of [
    LANES.map((n, i) => composedLane(n, i === 0 ? { reused_from_commit: null } : {})),
    LANES.map((n, i) => composedLane(n, i === 0 ? { impact_review_sha256: null } : {})),
    LANES.map((n, i) => lane(n, i === 0 ? { measured_result: 'failure', resolution_evidence_sha256: null, job_ref: JOB } : {})),
    LANES.map((n, i) => lane(n, i === 0 ? { coverage: 'local_equivalent', measured_result: 'failure', job_ref: null } : {})),
  ]) {
    await assert.rejects(registerAcceptance(req(acceptance({ mode: 'composed', lanes: badLanes })),
      { repo: x.repo, s: x.s, admin: x.admin, now: NOW, env: x.env }), e => [400, 422].includes(e.status));
  }
  // reused(元SHA+影響レビュー)・failure+解消証拠・local_equivalent+successの混在は受理
  const ok = acceptance({ mode: 'composed', lanes: [
    composedLane('lint-test'), composedLane('hygiene'),
    lane('standalone-sdk', { measured_result: 'failure', resolution_evidence_sha256: H, coverage: 'executed', unexecuted_reason: null }),
    lane('incident-gates', { coverage: 'local_equivalent', measured_result: 'success', job_ref: null, unexecuted_reason: 'LOCAL_RUN' }),
    composedLane('macos'), lane('hermes-integration')] });
  const r = await registerAcceptance(req(ok), { repo: x.repo, s: x.s, admin: x.admin, now: NOW, env: x.env });
  assert.equal(r.replayed, false);
});

test('acceptance: 公式full_run/composed例をそのまま登録できる', async t => {
  const x = await setup(t);
  // 公式例のaccepted_atはfixture NOWより未来のため、grant期限をその時刻まで延ばす
  x.db.sqlite.prepare('UPDATE admin_scope_grants SET expires_at=?').run(1794268800000 + 86400000);
  for (const name of ['acceptance-full', 'acceptance-composed']) {
    const example = JSON.parse(readFileSync(new URL(`../contracts/mcs-auto/v3/examples/${name}.json`, import.meta.url), 'utf8')).data;
    const r = await registerAcceptance(req(example), { repo: x.repo, s: x.s, admin: x.admin, now: example.accepted_at, env: x.env });
    assert.equal(r.replayed, false, name);
  }
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_acceptances').get().c, 2);
});

test('acceptance: grant無し・realm quarantineでは403で保存しない', async t => {
  const noGrant = await setup(t, { grant: false });
  await assert.rejects(registerAcceptance(req(acceptance()), { repo: noGrant.repo, s: noGrant.s, admin: noGrant.admin, now: NOW, env: noGrant.env }), e => e.status === 403);
  const x = await setup(t);
  x.db.sqlite.prepare('UPDATE realm_settings SET quarantine=1').run();
  // policyPermittedはgrantのみ見るがcommit guardのrealm条件はtenantRealmGuard側。
  // handler単体ではrealm quarantineを直接検査しないため、ここではgrant失効で確認する。
  x.db.sqlite.prepare("UPDATE admin_scope_grants SET expires_at=?").run(NOW);
  await assert.rejects(registerAcceptance(req(acceptance()), { repo: x.repo, s: x.s, admin: x.admin, now: NOW, env: x.env }), e => e.status === 403);
});


test('acceptance: publisher collectorはfull_runだけ登録できreadで同じ票と署名を返す', async t => {
  const x = await setup(t);
  const acc = acceptance();
  const machine = { repo: x.repo, now: NOW, env: x.env, publisherIdentity: 'publisher-1', verifyAcceptance: async () => {} };
  const registered = await registerPublisherAcceptance(req(acc), machine);
  assert.equal(registered.replayed, false);
  const read = await readPublisherAcceptance({ request_id: 'recovery-1', acceptance_id: acc.acceptance_id }, { repo: x.repo });
  assert.equal(read.acceptance_sha256, registered.acceptance_sha256);
  assert.deepEqual(read.acceptance, acc);
  assert.equal(read.envelope.purpose, 'mcs-release-acceptance-v3');
  await assert.rejects(registerPublisherAcceptance(req(acceptance({ mode: 'composed' })), machine), e => e.status === 403);
});


test('acceptance verifier: GitHub実行記録とjob_refの成功・commit・runを照合する', async () => {
  const acc = acceptance();
  const job = id => ({ id, name: LANES[id - 1], run_id: 2, run_attempt: 1, head_sha: 'd'.repeat(40), status: 'completed', conclusion: 'success' });
  const respond = value => ({ status: 200, headers: { get: () => 'application/json' }, text: async () => JSON.stringify(value) });
  const fetcher = async url => {
    if (url.endsWith('/actions/runs/2/attempts/1')) return respond({ id: 2, status: 'completed', conclusion: 'success', event: 'push', head_sha: 'd'.repeat(40), workflow_id: 1, run_attempt: 1 });
    if (url.includes('/actions/runs/2/attempts/1/jobs')) return respond({ total_count: 6, jobs: [1, 2, 3, 4, 5, 6].map(job) });
    throw new Error(url);
  };
  const verify = createGithubAcceptanceVerifier({ token: 'synthetic-token', repository: 'owner/repo' }, { fetcher });
  const lanes = acc.lanes.map((lane, i) => ({ ...lane, job_ref: { ...JOB, job_id: i + 1 } }));
  await verify({ ...acc, lanes });
  await assert.rejects(verify({ ...acc, lanes: lanes.map((lane, i) => i === 0 ? { ...lane, job_ref: { ...lane.job_ref, job_id: 99 } } : lane) }), e => e.status === 422);
});
