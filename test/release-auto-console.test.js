import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { NOW, fleetDatabase, fleetEnv, accessFixture } from './support.js';
import { digest } from '../src/security.js';
import { createConsole } from '../fleet/console.js';
import { csrfToken } from '../fleet/access.js';
import { canonicalAuto } from '../fleet/releases/auto/contracts.js';

// R18: /admin/v3/mcs/policies/* がroot self Console入口から到達し、
// Access/MFA/CSRF・operator_owner・release.rollout.manage grantを全て要求することを
// HTTP入口レベルで検証する。handler単体試験だけではdispatch欠落を検出できない。
const sql = n => readFileSync(new URL('../fleet/migrations/' + n, import.meta.url), 'utf8');
const H = 'a'.repeat(64);
const REALM = 'realm-console-v3';
const POLICY_ID = crypto.randomUUID();
const uuid = () => crypto.randomUUID();
const STAGES = ['self', 'pilot', 'pct10', 'pct50', 'general']
  .map((stage, i) => ({ stage, cumulative_basis_points: [100, 500, 1000, 5000, 10000][i], soak_ms: 3600000, min_new_verified: 0, requires_manual_advance: i < 4 }));

function rolloutPolicy(revision = 1) {
  return {
    schema_version: 'mcs.rollout-policy.v3', policy_id: POLICY_ID, policy_revision: revision,
    product_scope: { product: 'hermes-mcs', environment: 'synthetic', trust_domain: 'td', stream_id: 'st' },
    promotion_mode: 'manual', start_self_on_registration: false, stages: STAGES,
    max_parallel_devices: 2, max_parallel_per_tenant: 1, health_interval_ms: 60000, max_health_gap_ms: 120000,
    max_health_observation_age_ms: 30000, assignment_wait_ms: 3600000, max_tenants: 10, max_devices: 100, max_profiles: 2,
    rank_key_id: 'rank-key-1', issued_at: NOW - 1000, expires_at: NOW + 86400000,
    max_wave_tenants: 2, wave_soak_ms: 3600000, tenant_canary_soak_ms: 3600000,
  };
}

async function setup(t, { grant = true, role = 'operator_owner', flags = true } = {}) {
  const db = fleetDatabase(); t.after(() => db.close());
  for (const m of ['0020_mcs_auto_foundation.sql', '0021_mcs_auto_rollout.sql', '0022_mcs_auto_enrollment_profile.sql', '0023_mcs_auto_policy_admin.sql', '0024_mcs_auto_rollout_permission.sql']) db.sqlite.exec(sql(m));
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(REALM);
  db.sqlite.prepare("INSERT INTO tenant_contracts(tenant_id,created_at,updated_at) VALUES('self',?,?)").run(NOW, NOW);
  const env = { ...fleetEnv(db), REALM_EPOCH: REALM };
  if (flags) Object.assign(env, { MCS_AUTO_ENABLED: 'true', MCS_AUTO_ENROLLMENT_ENABLED: 'true', SUPPORT_ENABLED: 'true', RELEASE_ENABLED: 'true' });
  const jwt = await accessFixture(env);
  const worker = createConsole(() => NOW, jwt.fetcher);
  const identity = { issuer: env.ACCESS_ISSUER, subject: 'synthetic-owner' };
  const csrf = await csrfToken(env, identity, NOW);
  const post = async (path, body, { token = jwt.jwt, origin = 'https://console.invalid', csrf: c = csrf } = {}) =>
    worker.fetch(new Request('https://console.invalid' + path, {
      method: 'POST',
      headers: { 'cf-access-jwt-assertion': token, origin, 'content-type': 'application/json' },
      body: JSON.stringify({ ...body, csrf: c }),
    }), env);
  if (role !== 'operator_owner')
    db.sqlite.prepare("UPDATE admin_memberships SET role=? WHERE tenant_id='self'").run(role);
  if (grant)
    db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at)
      VALUES('self',?,?,'synthetic-owner','self','synthetic','installation',NULL,'release.rollout.manage',1,?,?,?,?)`)
      .run(uuid(), env.ACCESS_ISSUER, REALM, NOW - 1, NOW + 86400000, NOW);
  return { db, env, jwt, worker, post, csrf };
}

const previewBody = (policy, expected = 0) => ({
  schema_version: 'mcs.policy-preview-request.v3', request_id: uuid(), request_nonce: H,
  action: 'approve', policy, expected_policy_revision: expected,
});
const psha = async preview => digest(canonicalAuto(preview, { definition: 'PolicyPreview' }));
const actionBody = async (preview, action) => ({
  schema_version: 'mcs.policy-action-request.v3', request_id: uuid(), request_nonce: H,
  preview_id: preview.preview_id, preview_sha256: await psha(preview), action,
  policy_id: preview.policy.policy_id, policy_sha256: preview.policy_sha256,
  expected_policy_revision: preview.expected_policy_revision,
  reason_code: action === 'approve' ? 'POLICY_APPROVED' : 'POLICY_REVOKED',
});

test('console: self operator_owner+grantでpolicy preview→approve→revokeがHTTP経路で完結する', async t => {
  const x = await setup(t);
  const policy = rolloutPolicy(1);
  const previewRes = await x.post('/admin/v3/mcs/policies/preview', previewBody(policy));
  assert.equal(previewRes.status, 200);
  const preview = await previewRes.json();
  assert.equal(preview.action, 'approve');
  const approveRes = await x.post('/admin/v3/mcs/policies/approve', await actionBody(preview, 'approve'));
  assert.equal(approveRes.status, 200);
  assert.equal((await approveRes.json()).status, 'active');
  const head = x.db.sqlite.prepare('SELECT active FROM mcs_auto_policy_versions WHERE policy_id=?').get(POLICY_ID);
  assert.equal(head.active, 1);
  // revoke用previewはactive head revision=1を対象にする
  const revPolicy = rolloutPolicy(1);
  const revPreviewRes = await x.post('/admin/v3/mcs/policies/preview', {
    schema_version: 'mcs.policy-preview-request.v3', request_id: uuid(), request_nonce: H,
    action: 'revoke', policy: revPolicy, expected_policy_revision: 1,
  });
  assert.equal(revPreviewRes.status, 200);
  const revPreview = await revPreviewRes.json();
  const revokeRes = await x.post('/admin/v3/mcs/policies/revoke', await actionBody(revPreview, 'revoke'));
  assert.equal(revokeRes.status, 200);
  assert.equal(x.db.sqlite.prepare('SELECT active FROM mcs_auto_policy_versions WHERE policy_id=?').get(POLICY_ID).active, 0);
});

test('console: operator_owner以外・grant欠落/失効・CSRF不正・flag OFFを拒否する', async t => {
  // tenant_admin相当: operator_ownerでないmembershipはAccess段階で403
  const denied = await setup(t, { role: 'tenant_admin' });
  const policy = rolloutPolicy(1);
  assert.equal((await denied.post('/admin/v3/mcs/policies/preview', previewBody(policy))).status, 403);
  // grant無しのoperator_ownerも403
  const noGrant = await setup(t, { grant: false });
  assert.equal((await noGrant.post('/admin/v3/mcs/policies/preview', previewBody(policy))).status, 403);
  // 失効grantも403
  const expired = await setup(t);
  expired.db.sqlite.prepare("UPDATE admin_scope_grants SET expires_at=? WHERE permission='release.rollout.manage'").run(NOW);
  assert.equal((await expired.post('/admin/v3/mcs/policies/preview', previewBody(policy))).status, 403);
  // CSRF不正はverifyCSRFで403、dispatchへ届かない
  const x = await setup(t);
  assert.equal((await x.post('/admin/v3/mcs/policies/preview', previewBody(policy), { csrf: '0'.repeat(75) })).status, 403);
  // flag OFFはroute非公開404
  const off = await setup(t, { flags: false });
  assert.equal((await off.post('/admin/v3/mcs/policies/preview', previewBody(policy))).status, 404);
  // いずれの拒否でもpolicy版もactionも残らない
  for (const y of [denied, noGrant, expired, x, off])
    assert.equal(y.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_policy_versions').get().c, 0);
});
