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
const admin = { issuer: 'https://synthetic.cloudflareaccess.com', subject: 'tenant-admin-1', expiresAt: NOW + 60000, csrfExpiresAt: NOW + 60000 };
const STAGES = ['self', 'pilot', 'pct10', 'pct50', 'general']
  .map((stage, i) => ({ stage, cumulative_basis_points: [100, 500, 1000, 5000, 10000][i], soak_ms: 3600000, min_new_verified: 0, requires_manual_advance: i < 4 }));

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
  for (const m of ['0020_mcs_auto_foundation.sql', '0021_mcs_auto_rollout.sql', '0022_mcs_auto_enrollment_profile.sql', '0023_mcs_auto_policy_admin.sql']) db.sqlite.exec(sql(m));
  db.sqlite.prepare("INSERT INTO admin_memberships VALUES(?,?,'tenant-admin-1','tenant_admin',1)").run(TENANT, admin.issuer);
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
  const preview = await previewPolicy(previewReq(policy), { repo: x.repo, s: S, admin, now: NOW });
  assert.equal(preview.action, 'approve'); assert.equal(preview.expected_policy_revision, 0);
  assert.equal(preview.policy_sha256, await hashAutoV3('rollout-policy', policy));
  const receipt = await actionPolicy(await actionReq(preview, 'approve'), { repo: x.repo, s: S, admin, now: NOW });
  assert.equal(receipt.status, 'active'); assert.equal(receipt.policy_revision, 1);
  const row = x.db.sqlite.prepare('SELECT policy_revision,active,policy_sha256 FROM mcs_auto_policy_versions').get();
  assert.equal(row.active, 1); assert.equal(row.policy_sha256, preview.policy_sha256);
  // revoke: 同じpolicy bytesのheadを対象にする
  const revPreview = await previewPolicy(previewReq(policy, 'revoke', 1), { repo: x.repo, s: S, admin, now: NOW });
  const revReceipt = await actionPolicy(await actionReq(revPreview, 'revoke'), { repo: x.repo, s: S, admin, now: NOW });
  assert.equal(revReceipt.status, 'revoked');
  assert.equal(x.db.sqlite.prepare('SELECT active FROM mcs_auto_policy_versions').get().active, 0);
});

test('policy admin negatives: revision競合・preview hash違い・actor違い・expired preview・二重approveを拒否', async t => {
  const x = setup(t);
  const policy = rolloutPolicy(1);
  // expected revision不一致
  await assert.rejects(previewPolicy(previewReq(policy, 'approve', 5), { repo: x.repo, s: S, admin, now: NOW }), e => e.status === 409);
  const preview = await previewPolicy(previewReq(policy), { repo: x.repo, s: S, admin, now: NOW });
  // preview_sha256改竄
  const bad = await actionReq(preview, 'approve'); bad.preview_sha256 = H;
  await assert.rejects(actionPolicy(bad, { repo: x.repo, s: S, admin, now: NOW }), e => e.status === 409);
  // 別actorはpreviewを確定できない
  const other = { ...admin, subject: 'other-admin' };
  x.db.sqlite.prepare("INSERT INTO admin_memberships VALUES(?,?,'other-admin','tenant_admin',1)").run(TENANT, admin.issuer);
  await assert.rejects(actionPolicy(await actionReq(preview, 'approve'), { repo: x.repo, s: S, admin: other, now: NOW }), e => e.status === 409);
  // 期限切れpreview
  await assert.rejects(actionPolicy(await actionReq(preview, 'approve'), { repo: x.repo, s: S, admin, now: NOW + 300001 }), e => e.status === 404);
  // 正常approve後、同revisionの再approveはpreview段階で拒頭
  await actionPolicy(await actionReq(preview, 'approve'), { repo: x.repo, s: S, admin, now: NOW });
  await assert.rejects(previewPolicy(previewReq(policy), { repo: x.repo, s: S, admin, now: NOW }), e => e.status === 409);
});
