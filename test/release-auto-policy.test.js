import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fleetDatabase, NOW } from './support.js';
import { digest } from '../src/security.js';
import { AutoRepository } from '../fleet/releases/auto/repository.js';
import { previewPolicy, actionPolicy } from '../fleet/releases/auto/admin.js';
import { canonicalAuto, hashAutoV3 } from '../fleet/releases/auto/contracts.js';

const sql = n => readFileSync(new URL('../fleet/migrations/' + n, import.meta.url), 'utf8');
const H = 'a'.repeat(64);
const TENANT = 'self';
const S = { tenant: TENANT, installation: 'self', environment: 'synthetic' };
const POLICY_ID = crypto.randomUUID();
const uuid = () => crypto.randomUUID();
const ENV = { REALM_EPOCH: 'realm-policy-test' };
const admin = { issuer: 'https://synthetic.cloudflareaccess.com', subject: 'tenant-admin-1', expiresAt: NOW + 60000, csrfExpiresAt: NOW + 60000 };
const STAGES = ['self', 'pilot', 'pct10', 'pct50', 'general']
  .map((stage, i) => ({ stage, cumulative_basis_points: [0, 0, 1000, 5000, 10000][i], soak_ms: 3600000, min_new_verified: 0, requires_manual_advance: i < 4 }));

function rolloutPolicy(revision = 1, over = {}) {
  return {
    schema_version: 'mcs.rollout-policy.v3', policy_id: POLICY_ID, policy_revision: revision,
    product_scope: { product: 'hermes-mcs', environment: 'synthetic', trust_domain: 'td', stream_id: 'st' },
    promotion_mode: 'manual', start_self_on_registration: false, stages: STAGES,
    max_parallel_devices: 2, max_parallel_per_tenant: 1, health_interval_ms: 60000, max_health_gap_ms: 120000,
    max_health_observation_age_ms: 30000, assignment_wait_ms: 3600000, max_tenants: 10, max_devices: 100, max_profiles: 2,
    rank_key_id: 'rank-key-1', issued_at: NOW - 1000, expires_at: NOW + 86400000,
    max_wave_tenants: 2, wave_soak_ms: 3600000, tenant_canary_soak_ms: 3600000, ...over,
  };
}

function setup(t) {
  const db = fleetDatabase(); t.after(() => db.close());
  for (const m of ['0020_mcs_auto_foundation.sql', '0021_mcs_auto_rollout.sql', '0022_mcs_auto_enrollment_profile.sql', '0023_mcs_auto_policy_admin.sql', '0024_mcs_auto_rollout_permission.sql']) db.sqlite.exec(sql(m));
  db.sqlite.prepare("INSERT INTO admin_memberships VALUES(?,?,'tenant-admin-1','operator_owner',1)").run(TENANT, admin.issuer);
  db.sqlite.prepare("INSERT INTO tenant_contracts(tenant_id,created_at,updated_at) VALUES('self',?,?)").run(NOW, NOW);
  db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at)
    VALUES('self',?,?,'tenant-admin-1','self','synthetic','installation',NULL,'release.rollout.manage',1,?,?,?,?)`)
    .run(crypto.randomUUID(), admin.issuer, ENV.REALM_EPOCH, NOW - 1, NOW + 86400000, NOW);
  return { db, repo: new AutoRepository(db, () => NOW, { tenant: TENANT }) };
}

const previewReq = (policy, action = 'approve', expected = 0) => ({
  schema_version: 'mcs.policy-preview-request.v3', request_id: uuid(), request_nonce: H, action, policy, expected_policy_revision: expected,
});
const psha = async preview => digest(canonicalAuto(preview, { definition: 'PolicyPreview' }));
const actionReq = async (preview, action) => ({
  schema_version: 'mcs.policy-action-request.v3', request_id: uuid(), request_nonce: H,
  preview_id: preview.preview_id, preview_sha256: await psha(preview), action,
  policy_id: preview.policy.policy_id, policy_sha256: preview.policy_sha256,
  expected_policy_revision: preview.expected_policy_revision,
  reason_code: action === 'approve' ? 'POLICY_APPROVED' : 'POLICY_REVOKED',
});

test('policy admin: preview→approve→revoke が一連で成功する', async t => {
  const x = setup(t);
  const policy = rolloutPolicy(1);
  const preview = await previewPolicy(previewReq(policy), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(preview.action, 'approve'); assert.equal(preview.expected_policy_revision, 0);
  assert.equal(preview.policy_sha256, await hashAutoV3('rollout-policy', policy));
  const receipt = await actionPolicy(await actionReq(preview, 'approve'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(receipt.status, 'active'); assert.equal(receipt.policy_revision, 1);
  const row = x.db.sqlite.prepare('SELECT policy_revision,active,policy_sha256 FROM mcs_auto_policy_versions').get();
  assert.equal(row.active, 1); assert.equal(row.policy_sha256, preview.policy_sha256);
  // revoke: 同じpolicy bytesのheadを対象にする
  const revPreview = await previewPolicy(previewReq(policy, 'revoke', 1), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const revReceipt = await actionPolicy(await actionReq(revPreview, 'revoke'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(revReceipt.status, 'revoked');
  assert.equal(x.db.sqlite.prepare('SELECT active FROM mcs_auto_policy_versions').get().active, 0);
});

test('policy admin negatives: revision競合・preview hash違い・actor違い・expired preview・二重approveを拒否', async t => {
  const x = setup(t);
  const policy = rolloutPolicy(1);
  // expected revision不一致
  await assert.rejects(previewPolicy(previewReq(policy, 'approve', 5), { repo: x.repo, s: S, admin, now: NOW, env: ENV }), e => e.status === 409);
  const preview = await previewPolicy(previewReq(policy), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  // preview_sha256改竄
  const bad = await actionReq(preview, 'approve'); bad.preview_sha256 = H;
  await assert.rejects(actionPolicy(bad, { repo: x.repo, s: S, admin, now: NOW, env: ENV }), e => e.status === 409);
  // 別actor(同じく権限保持のoperator_owner)はpreviewを確定できない
  const other = { ...admin, subject: 'other-admin' };
  x.db.sqlite.prepare("INSERT INTO admin_memberships VALUES(?,?,'other-admin','operator_owner',1)").run(TENANT, admin.issuer);
  x.db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at)
    VALUES('self',?,?,'other-admin','self','synthetic','installation',NULL,'release.rollout.manage',1,?,?,?,?)`)
    .run(crypto.randomUUID(), admin.issuer, ENV.REALM_EPOCH, NOW - 1, NOW + 86400000, NOW);
  await assert.rejects(actionPolicy(await actionReq(preview, 'approve'), { repo: x.repo, s: S, admin: other, now: NOW, env: ENV }), e => e.status === 409);
  // 期限切れpreview
  await assert.rejects(actionPolicy(await actionReq(preview, 'approve'), { repo: x.repo, s: S, admin, now: NOW + 300001, env: ENV }), e => e.status === 404);
  // 正常approve後、同revisionの再approveはpreview段階で拒頭
  await actionPolicy(await actionReq(preview, 'approve'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await assert.rejects(previewPolicy(previewReq(policy), { repo: x.repo, s: S, admin, now: NOW, env: ENV }), e => e.status === 409);
});

test('policy admin R5: tenant_admin・grant失効・非self tenantを拒否', async t => {
  const x = setup(t);
  const policy = rolloutPolicy(1);
  // self tenant_admin( operator_ownerでもgrant保持でもない)はglobal policyを操作できない
  const tenantAdmin = { ...admin, subject: 'policy-tenant-admin' };
  x.db.sqlite.prepare("INSERT INTO admin_memberships VALUES(?,?,'policy-tenant-admin','tenant_admin',1)").run(TENANT, admin.issuer);
  await assert.rejects(previewPolicy(previewReq(policy), { repo: x.repo, s: S, admin: tenantAdmin, now: NOW, env: ENV }), e => [403, 409].includes(e.status));
  // grant失効後はoperator_ownerでも拒否
  x.db.sqlite.prepare("UPDATE admin_scope_grants SET revoked_at=? WHERE permission='release.rollout.manage'").run(NOW);
  await assert.rejects(previewPolicy(previewReq(policy), { repo: x.repo, s: S, admin, now: NOW, env: ENV }), e => [403, 409].includes(e.status));
  // 非self tenantは入口で拒否
  const customer = { tenant: 'tenant-a', installation: 'inst-a', environment: 'synthetic' };
  await assert.rejects(previewPolicy(previewReq(policy), { repo: x.repo, s: customer, admin, now: NOW, env: ENV }), e => e.status === 403);
});

test('policy admin R21: RolloutPolicy semantic違反をpreviewで拒否し永続化しない', async t => {
  const x = setup(t);
  const base = rolloutPolicy(1);
  const cases = {
    stage_reorder: { stages: [...base.stages].reverse() },
    stage_dup: { stages: [base.stages[0], base.stages[0], ...base.stages.slice(2)] },
    stage_missing: { stages: base.stages.slice(0, 4) },
    bp_mismatch: { stages: base.stages.map((s, i) => i === 2 ? { ...s, cumulative_basis_points: 999 } : s) },
    gap_lt_interval: { max_health_gap_ms: 30000 },
    freshness_gt_gap: { max_health_observation_age_ms: 200000 },
    time_reversed: { issued_at: NOW + 90000000 },
  };
  for (const [name, over] of Object.entries(cases)) {
    await assert.rejects(previewPolicy(previewReq(rolloutPolicy(1, over)), { repo: x.repo, s: S, admin, now: NOW, env: ENV }),
      e => e.status === 422, name);
  }
  // 正規policyは受理される
  await previewPolicy(previewReq(base), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_policy_previews').get().c, 1);
});

test('policy admin R7: grant期限を跨ぐcommitをcommit guardが拒否', async t => {
  const x = setup(t);
  const policy = rolloutPolicy(1);
  // 事前検査(now=NOW)は通るが、commit時点($NOW)では失効しているgrantを作る
  x.db.sqlite.prepare("UPDATE admin_scope_grants SET expires_at=? WHERE permission='release.rollout.manage'").run(NOW + 100);
  const adminLong = { ...admin, expiresAt: NOW + 3600000, csrfExpiresAt: NOW + 3600000 };
  const origBatch = x.db.batch.bind(x.db);
  const origClock = x.db.clock;
  x.db.batch = async stmts => {
    x.db.clock = () => NOW + 100000;
    try { return await origBatch(stmts); } finally { x.db.clock = origClock; }
  };
  await assert.rejects(previewPolicy(previewReq(policy), { repo: x.repo, s: S, admin: adminLong, now: NOW, env: ENV }),
    e => [401, 403, 409].includes(e.status));
  x.db.batch = origBatch;
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_policy_previews').get().c, 0);
});

test('policy admin R8 TX01: 同一業務request_idの過去commitがguard拒否を迂回しない', async t => {
  const x = setup(t);
  const policy = rolloutPolicy(1);
  const preview = await previewPolicy(previewReq(policy), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await actionPolicy(await actionReq(preview, 'approve'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const revPreview = await previewPolicy(previewReq(policy, 'revoke', 1), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const actionRequest = await actionReq(revPreview, 'revoke');
  // 旧実装がcommit IDへ使っていた業務request_idと同じ値の過去commit行をseedする
  x.db.sqlite.prepare("INSERT INTO request_commits(tenant_id,request_id,result,created_at) VALUES('self',?,'{}',?)")
    .run(actionRequest.request_id, NOW - 1000);
  // action読取り後・batch前にpolicy headを進め、commit guardのEXISTSを不成立にする
  const origBatch = x.db.batch.bind(x.db);
  x.db.batch = async stmts => {
    x.db.sqlite.prepare('UPDATE mcs_auto_policy_versions SET policy_revision=policy_revision+1 WHERE policy_id=?').run(policy.policy_id);
    return origBatch(stmts);
  };
  await assert.rejects(actionPolicy(actionRequest, { repo: x.repo, s: S, admin, now: NOW, env: ENV }), e => e.status === 409);
  x.db.batch = origBatch;
  // guard不成立の試行はaction/receipt/auditを残さず、seedしたhead変更以外を書かない
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) c FROM mcs_auto_policy_actions WHERE action='revoke'").get().c, 0);
  assert.equal(x.db.sqlite.prepare('SELECT policy_revision FROM mcs_auto_policy_versions').get().policy_revision, 2);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) c FROM audit_events WHERE action='MCS_AUTO_POLICY_REVOKED'").get().c, 0);
  // 新しいcommit IDで成功した試行は業務request_idをrequest_commitsへ残さない
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) c FROM request_commits WHERE tenant_id='self' AND request_id=?")
    .get(actionRequest.request_id).c, 1);
});
