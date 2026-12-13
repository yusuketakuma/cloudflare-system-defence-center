import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { readFileSync } from 'node:fs';
import { NOW, fleetDatabase, fleetEnv, accessFixture } from './support.js';
import { digest } from '../src/security.js';
import { createConsole } from '../fleet/console.js';
import { csrfToken } from '../fleet/access.js';
import { canonicalAuto, hashAutoV3, validateAutoValue } from '../fleet/releases/auto/contracts.js';
import { canonical } from '../fleet/support/contracts.js';

// R18: /admin/v3/mcs/policies/* がroot self Console入口から到達し、
// Access/MFA/CSRF・operator_owner・release.rollout.manage grantを全て要求することを
// HTTP入口レベルで検証する。handler単体試験だけではdispatch欠落を検出できない。
const sql = n => readFileSync(new URL('../fleet/migrations/' + n, import.meta.url), 'utf8');
const H = 'a'.repeat(64);
const REALM = 'realm-console-v3';
const POLICY_ID = crypto.randomUUID();
const uuid = () => crypto.randomUUID();
const STAGES = ['self', 'pilot', 'pct10', 'pct50', 'general']
  .map((stage, i) => ({ stage, cumulative_basis_points: [0, 0, 1000, 5000, 10000][i], soak_ms: 3600000, min_new_verified: 0, requires_manual_advance: i < 4 }));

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

async function setup(t, { grant = true, role = 'operator_owner', flags = true, rollout = false } = {}) {
  const db = fleetDatabase(); t.after(() => db.close());
  for (const m of ['0020_mcs_auto_foundation.sql', '0021_mcs_auto_rollout.sql', '0022_mcs_auto_enrollment_profile.sql', '0023_mcs_auto_policy_admin.sql', '0024_mcs_auto_rollout_permission.sql',
    // rolloutの評価と操作まで通す試験だけが使う。
    ...(rollout ? ['0026_mcs_auto_rollout_create.sql', '0029_mcs_auto_rollout_actions.sql', '0036_mcs_auto_rollout_scope.sql'] : [])]) db.sqlite.exec(sql(m));
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(REALM);
  db.sqlite.prepare("INSERT INTO tenant_contracts(tenant_id,created_at,updated_at) VALUES('self',?,?)").run(NOW, NOW);
  const env = { ...fleetEnv(db), REALM_EPOCH: REALM };
  if (flags) Object.assign(env, { MCS_AUTO_ENABLED: 'true', MCS_AUTO_ENROLLMENT_ENABLED: 'true', MCS_ROLLOUT_ENABLED: 'true', SUPPORT_ENABLED: 'true', RELEASE_ENABLED: 'true' });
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

// R27/r33: self root Console経路でのpropose受入を検証する。
// self ConsoleのaccessIdentityはoperator_owner membershipを必須とし、
// operator_ownerはadminScopeGuardのself特例(m.tenant_id='self')でdevice grantを
// 経由しないため、device限定grantによるY拒否はself経路では発生しない(既存C0 semantics)。
// device scope拒否はhandler層のlookupMembership/adminScopeGuardで担保され、
// 既存のcustomer経路(/tenants/...、末尾の別試験)でX成功/Y拒否として観測できる。
// ここではself経路のpositive受入と非operator_ownerの入口拒否を確認する。
const PROFILE = { profile_id: 'auto-mini', profile_sha256: H, runtime_mode: 'standalone', os: 'macos', cpu: 'arm64', python: [3, 14], control_closure_sha256: H };

function seedAutoEnrollment(db, { tenant = 'self', installation = 'self', device, realm = REALM }) {
  db.sqlite.prepare(`INSERT INTO mcs_auto_enrollments(tenant_id,installation_id,device_id,realm_epoch,product,trust_domain,environment,stream_id,
    consent_id,consent_sha256,consent_raw,profile_sha256,profile_raw,local_consent_epoch,central_policy_epoch,state,qualification_id,qualification_sha256,pilot_opt_in,enrollment_revision,expires_at,updated_at)
    VALUES(?,?,?,?, 'hermes-mcs','td','synthetic','st',NULL,NULL,NULL,?,?,1,1,'pending',NULL,NULL,0,1,NULL,?)`)
    .run(tenant, installation, device, realm, PROFILE.profile_sha256, canonical(PROFILE), NOW);
}

async function seedAutoPolicy(db, over = {}) {
  const policy = { ...rolloutPolicy(1), ...over };
  const sha = await hashAutoV3('rollout-policy', policy);
  db.sqlite.prepare(`INSERT INTO mcs_auto_policy_versions(policy_id,policy_revision,policy_raw,policy_sha256,approved_actor_ref,approval_receipt_sha256,valid_from,valid_until,active)
    VALUES(?,1,?,?,?,?,?,NULL,1)`)
    .run(policy.policy_id, canonical(policy), sha, H, H, NOW - 1);
  return { policy, sha };
}

function proposalReq(scope, { policy, sha }) {
  return {
    schema_version: 'mcs.enrollment-proposal-request.v3', request_id: uuid(), request_nonce: H,
    proposal_id: uuid(), scope, profile_sha256: PROFILE.profile_sha256,
    rollout_policy_id: policy.policy_id, rollout_policy_sha256: sha,
    expected_enrollment_revision: 1, timezone: 'Asia/Tokyo',
    windows: [{ weekday: 0, start_minute: 120, end_minute: 240 }],
    max_prepare_seconds: 60, max_prepare_attempts_24h: 2, max_prepare_seconds_24h: 120,
    early_adopter: false, consent_expires_at: NOW + 86400000,
  };
}

test('console: enrollments/proposeがHTTP経路で受理され、非operator_ownerは入口で拒否される', async t => {
  const x = await setup(t);
  const deviceX = uuid();
  const scopeX = { product: 'hermes-mcs', tenant: 'self', installation: 'self',
    device_id: deviceX, realm_epoch: REALM, environment: 'synthetic', stream_id: 'st' };
  x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,'self','synthetic','X','active',?)").run(deviceX, NOW);
  seedAutoEnrollment(x.db, { device: deviceX });
  const { policy, sha } = await seedAutoPolicy(x.db);
  // operator_ownerはself Console経路でproposeを完遂できる(経路受入)
  const ok = await x.post('/admin/v3/mcs/enrollments/propose', proposalReq(scopeX, { policy, sha }));
  assert.equal(ok.status, 200);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_enrollment_proposals').get().c, 1);
  assert.equal(x.db.sqlite.prepare('SELECT enrollment_revision FROM mcs_auto_enrollments WHERE device_id=?').get(deviceX).enrollment_revision, 2);
  // tenant_admin相当はaccessIdentityのoperator_owner必須で入口拒否、書込み無し
  const denied = await setup(t, { role: 'tenant_admin' });
  const deviceY = uuid();
  denied.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,'self','synthetic','Y','active',?)").run(deviceY, NOW);
  seedAutoEnrollment(denied.db, { device: deviceY });
  const yScope = { ...scopeX, device_id: deviceY };
  const res = await denied.post('/admin/v3/mcs/enrollments/propose', proposalReq(yScope, { policy, sha }));
  assert.equal(res.status, 403);
  assert.equal(denied.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_enrollment_proposals').get().c, 0);
});

// R27/r42: 実customer Console HTTP経路(/tenants/<tenant>/<installation>/admin/v3/mcs/)
// でのpropose受入を検証する。self root経路はaccessIdentityがoperator_ownerを必須とし
// operator_ownerはadminScopeGuardのself特例でdevice grantを経由しないため、
// device限定grantのX成功/Y拒否はcustomer経路でのみ観測できる。
// customerConsoleはscope解決→role('fleet.manage')入口(resourceAlias 'd')→
// autoAdminMutation dispatchを通り、operator_owner bypassはself tenant限定のため
// customer tenantではdevice scope grantが実効的な認可境界になる。
const CTENANT = 'tenant-a', CINSTALL = 'installation-a', CSUBJECT = 'synthetic-admin';

async function customerSetup(t) {
  const db = fleetDatabase(); t.after(() => db.close());
  for (const m of ['0020_mcs_auto_foundation.sql', '0021_mcs_auto_rollout.sql', '0022_mcs_auto_enrollment_profile.sql', '0023_mcs_auto_policy_admin.sql', '0024_mcs_auto_rollout_permission.sql']) db.sqlite.exec(sql(m));
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(REALM);
  const env = { ...fleetEnv(db), REALM_EPOCH: REALM, CUSTOMER_ENABLED: 'true',
    MCS_AUTO_ENABLED: 'true', MCS_AUTO_ENROLLMENT_ENABLED: 'true', MCS_ROLLOUT_ENABLED: 'true', SUPPORT_ENABLED: 'true', RELEASE_ENABLED: 'true' };
  db.sqlite.prepare("INSERT INTO tenants VALUES('tenant-a')").run();
  db.sqlite.prepare("INSERT INTO installations VALUES('tenant-a','installation-a','synthetic','Synthetic installation')").run();
  db.sqlite.prepare(`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
    VALUES('tenant-a','active','synthetic-consent','versions-process-public-inventory-v1',?,?,'synthetic-admin-ref','synthetic-maintenance-ref','synthetic-notification-ref','synthetic-incident-ref','synthetic-stop-ref','synthetic-return-ref','synthetic-backup-ref',0,?,?)`)
    .run(NOW - 1, NOW + 86400000, NOW, NOW);
  db.sqlite.prepare("INSERT INTO admin_memberships VALUES('tenant-a',?,'synthetic-admin','tenant_admin',1)").run(env.ACCESS_ISSUER);
  const jwt = await accessFixture(env);
  const worker = createConsole(() => NOW, jwt.fetcher);
  const csrf = await csrfToken(env, { issuer: env.ACCESS_ISSUER, subject: CSUBJECT }, NOW, CTENANT);
  const post = async (path, body) => worker.fetch(new Request(`https://console.invalid/tenants/${CTENANT}/${CINSTALL}${path}`, {
    method: 'POST',
    headers: { 'cf-access-jwt-assertion': await jwt.token({ sub: CSUBJECT }), origin: 'https://console.invalid', 'content-type': 'application/json' },
    body: JSON.stringify({ ...body, csrf }),
  }), env);
  return { db, env, jwt, worker, post };
}

function seedDeviceGrant(db, env, device) {
  db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at)
    VALUES('tenant-a',?,?,'synthetic-admin','installation-a','synthetic','device',?,'fleet.manage',1,?,?,?,?)`)
    .run(uuid(), env.ACCESS_ISSUER, device, REALM, NOW - 1, NOW + 86400000, NOW);
}

test('customer console: device限定grantでX成功/Y拒否が実customer経路で観測できる', async t => {
  const x = await customerSetup(t);
  const deviceX = uuid(), deviceY = uuid();
  // one_active_device_per_installation制約のため同一installationではactiveはXのみ、Yはpending(guardはstateを見ない)
  x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('tenant-a',?,'installation-a','synthetic','X','active',?)").run(deviceX, NOW);
  x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('tenant-a',?,'installation-a','synthetic','Y','pending',?)").run(deviceY, NOW);
  // 両deviceにpending enrollmentをseedし、grantはXのみ → Y拒否はgrant起因と特定できる
  seedAutoEnrollment(x.db, { tenant: CTENANT, installation: CINSTALL, device: deviceX });
  seedAutoEnrollment(x.db, { tenant: CTENANT, installation: CINSTALL, device: deviceY });
  seedDeviceGrant(x.db, x.env, deviceX);
  const { policy, sha } = await seedAutoPolicy(x.db);
  const scopeX = { product: 'hermes-mcs', tenant: CTENANT, installation: CINSTALL,
    device_id: deviceX, realm_epoch: REALM, environment: 'synthetic', stream_id: 'st' };
  // X: device限定fleet.manage grant保有 → customer経路でpropose成功
  const ok = await x.post('/admin/v3/mcs/enrollments/propose', proposalReq(scopeX, { policy, sha }));
  assert.equal(ok.status, 200);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) c FROM mcs_auto_enrollment_proposals WHERE tenant_id='tenant-a'").get().c, 1);
  assert.equal(x.db.sqlite.prepare('SELECT enrollment_revision r FROM mcs_auto_enrollments WHERE device_id=?').get(deviceX).r, 2);
  // Y: enrollment/deviceは存在するがdevice限定grant対象外 → 入口roleはX行で通過後、
  // handler層lookupMembership(device=Y)が拒否。proposal・revision更新は残らない
  const ng = await x.post('/admin/v3/mcs/enrollments/propose',
    proposalReq({ ...scopeX, device_id: deviceY }, { policy, sha }));
  assert.equal(ng.status, 403);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) c FROM mcs_auto_enrollment_proposals WHERE tenant_id='tenant-a'").get().c, 1);
  assert.equal(x.db.sqlite.prepare('SELECT enrollment_revision r FROM mcs_auto_enrollments WHERE device_id=?').get(deviceY).r, 1);
});

// 08_STAGED_ROLLOUT/AT119: p>ceil(N/10)のcohortでpct10進行をpreviewする際、
// Consoleがpilot_minimum_exceptionを明示表示しadvance formへ必須確認を挿入する。
test('console: rollout詳細はpilot_minimum_exceptionを警告表示しpct10進行へ明示確認を要求する', async t => {
  const x = await setup(t);
  const rolloutId = uuid(), publicationId = uuid();
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_publications(publication_id,product,trust_domain,environment,stream_id,
    repo_id,tag,tag_oid,source_commit,request_id,request_hash,publisher_policy_sha256,publisher_identity,
    acceptance_sha256,phase,revision,fencing_token,code_seq,core_digest,target_digest,asset_set_sha256,
    github_release_id,lease_expires_at,created_at,updated_at)
    VALUES(?, 'hermes-mcs','td','synthetic','st', 1,'v1.0.0', ?, ?, ?, ?, ?, 'publisher', ?, 'registered',1,1,1, ?,?,?, NULL,?,?,?)`)
    .run(publicationId, 'b'.repeat(40), 'b'.repeat(40), uuid(), H, H, H, 'c'.repeat(64), 'c'.repeat(64), 'c'.repeat(64), NOW, NOW, NOW);
  x.db.sqlite.prepare(`INSERT INTO mcs_rollouts(rollout_id,product,trust_domain,environment,stream_id,
    publication_id,target_release_id,rollout_policy_id,rollout_policy_revision,rollout_policy_sha256,
    cohort_id,cohort_sha256,cohort_sealed,cohort_size,current_stage,status,revision,
    authorization_epoch,allocation_epoch,health_revision,freeze_at,pause_reason,
    requires_manual_advance,created_at,updated_at)
    VALUES(?, 'hermes-mcs','td','synthetic','st', ?, ?, 'policy-console',1,?, ?, ?,1,4,'pilot','active',1,1,1,1,?,NULL,1,?,?)`)
    .run(rolloutId, publicationId, H, H, uuid(), H, NOW, NOW, NOW);
  for (let n = 1; n <= 4; n++)
    x.db.sqlite.prepare('INSERT INTO mcs_rollout_tenants(rollout_id,tenant_id,pilot,rank,rank_sha256) VALUES(?,?,1,?,?)')
      .run(rolloutId, `tenant-${n}`, n, H);
  const res = await x.worker.fetch(new Request('https://console.invalid/rollouts/' + rolloutId,
    { headers: { 'cf-access-jwt-assertion': x.jwt.jwt, origin: 'https://console.invalid' } }), x.env);
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /pilot_minimum_exception/);
  assert.match(html, /新規non-pilot追加は0件/);
  assert.match(html, /<input type="checkbox" required/);
});

// 概要はflag+table存在の両方を満たすときだけrollout集計を読み、
// 承認待ち・停止・中止処理中と未解決operationを要確認へ集約する。
test('console: 概要がrollout状態・未解決operation・要確認を集約表示する', async t => {
  const x = await setup(t);
  const rolloutId = uuid(), publicationId = uuid();
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_publications(publication_id,product,trust_domain,environment,stream_id,
    repo_id,tag,tag_oid,source_commit,request_id,request_hash,publisher_policy_sha256,publisher_identity,
    acceptance_sha256,phase,revision,fencing_token,code_seq,core_digest,target_digest,asset_set_sha256,
    github_release_id,lease_expires_at,created_at,updated_at)
    VALUES(?, 'hermes-mcs','td','synthetic','st', 1,'v1.0.0', ?, ?, ?, ?, ?, 'publisher', ?, 'registered',1,1,1, ?,?,?, NULL,?,?,?)`)
    .run(publicationId, 'b'.repeat(40), 'b'.repeat(40), uuid(), H, H, H, 'c'.repeat(64), 'c'.repeat(64), 'c'.repeat(64), NOW, NOW, NOW);
  x.db.sqlite.prepare(`INSERT INTO mcs_rollouts(rollout_id,product,trust_domain,environment,stream_id,
    publication_id,target_release_id,rollout_policy_id,rollout_policy_revision,rollout_policy_sha256,
    cohort_id,cohort_sha256,cohort_sealed,cohort_size,current_stage,status,revision,
    authorization_epoch,allocation_epoch,health_revision,freeze_at,pause_reason,
    requires_manual_advance,created_at,updated_at)
    VALUES(?, 'hermes-mcs','td','synthetic','st', ?, ?, 'policy-console',1,?, ?, ?,1,4,'pilot','paused',1,1,1,1,?,'OPERATOR_PAUSE',1,?,?)`)
    .run(rolloutId, publicationId, H, H, uuid(), H, NOW, NOW, NOW);
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_operations(tenant_id,device_id,operation_id,product,trust_domain,environment,stream_id,
    installation_id,realm_epoch,target_release_id,request_hash,phase,slot_held,execution_revision,revision,created_at,updated_at)
    VALUES('self',?,?,'hermes-mcs','td','synthetic','st','self','realm-console-v3',?,?,'unknown',0,1,1,?,?)`)
    .run(uuid(), uuid(), H, H, NOW, NOW);
  const res = await x.worker.fetch(new Request('https://console.invalid/',
    { headers: { 'cf-access-jwt-assertion': x.jwt.jwt } }), x.env);
  assert.equal(res.status, 200);
  const html = await res.text();
  for (const text of ['自動更新の段階配信', '一時停止', '未解決の更新operation', '承認待ち・停止・中止処理中', 'href="/rollouts"']) assert.ok(html.includes(text), text);
});

// 画面が配る実行時scriptをそのまま動かし、rolloutフォームの送信を実経路で確かめる。
// サーバー側の経路試験はcsrfと経路を自前で組むため、フォーム側の退行を検出できない。
const consoleHeaders = x => ({ 'cf-access-jwt-assertion': x.jwt.jwt, origin: 'https://console.invalid' });
const rolloutHTML = async (x, rolloutId) =>
  (await x.worker.fetch(new Request('https://console.invalid/rollouts/' + rolloutId, { headers: consoleHeaders(x) }), x.env)).text();
const rolloutForm = (html, action) => [...html.matchAll(/<form[^>]*data-rollout="([^"]*)"[^>]*>/g)].find(m => m[1] === action)?.[0];

async function submitRolloutForm(x, html, action) {
  const formTag = rolloutForm(html, action);
  assert.ok(formTag, `${action} form is rendered`);
  const dataset = Object.fromEntries([...formTag.matchAll(/data-([a-z-]+)="([^"]*)"/g)].map(m => [m[1].replace(/-(.)/g, (_, c) => c.toUpperCase()), m[2]]));
  // 送信はsubmit handlerの外で進むので、最後の応答を受けた後の結果表示を待つ。
  const button = { disabled: false }, listeners = {}, sent = [];
  let shown = '', settle; const settled = new Promise(resolve => { settle = resolve; });
  const output = { get textContent() { return shown; }, set textContent(value) { shown = value; if (sent.length) settle(); }, scrollIntoView() {} };
  const form = { dataset, querySelector: () => button, querySelectorAll: () => [] };
  const document = {
    addEventListener: (type, fn) => (listeners[type] ??= []).push(fn),
    getElementById: id => id === 'result' ? output : null,
    querySelector: selector => selector === 'meta[name="csrf"]' ? { content: /<meta name="csrf" content="([^"]*)"/.exec(html)[1] } : null,
    querySelectorAll: () => [],
  };
  const fetch = async (route, init) => {
    const response = await x.worker.fetch(new Request(new URL(route, 'https://console.invalid/'), { ...init, headers: { ...init.headers, ...consoleHeaders(x) } }), x.env);
    sent.push({ route, status: response.status, code: (await response.clone().json()).code });
    return response;
  };
  const script = /<script nonce="[^"]*">([\s\S]*?)<\/script>/.exec(html)[1];
  vm.runInNewContext(script, { document, fetch, crypto, FormData, URL, Blob, WeakMap, Date, JSON, Number, Object, Array, Uint8Array, Error,
    setTimeout: () => 0, location: { reload() {} }, window: {}, console });
  for (const fn of listeners.submit) await fn({ target: form, preventDefault() {} });
  await settled;
  return { sent, shown, dataset };
}

function seedConsoleRollout(x, { stage, status, policySha = H }) {
  const rolloutId = uuid(), publicationId = uuid();
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_publications(publication_id,product,trust_domain,environment,stream_id,
    repo_id,tag,tag_oid,source_commit,request_id,request_hash,publisher_policy_sha256,publisher_identity,
    acceptance_sha256,phase,revision,fencing_token,code_seq,core_digest,target_digest,asset_set_sha256,
    github_release_id,lease_expires_at,created_at,updated_at)
    VALUES(?, 'hermes-mcs','td','synthetic','st', 1,'v1.0.0', ?, ?, ?, ?, ?, 'publisher', ?, 'registered',1,1,1, ?,?,?, NULL,?,?,?)`)
    .run(publicationId, 'b'.repeat(40), 'b'.repeat(40), uuid(), H, H, H, 'c'.repeat(64), 'c'.repeat(64), 'c'.repeat(64), NOW, NOW, NOW);
  x.db.sqlite.prepare(`INSERT INTO mcs_rollouts(rollout_id,product,trust_domain,environment,stream_id,
    publication_id,target_release_id,rollout_policy_id,rollout_policy_revision,rollout_policy_sha256,
    cohort_id,cohort_sha256,cohort_sealed,cohort_size,current_stage,status,revision,
    authorization_epoch,allocation_epoch,health_revision,freeze_at,pause_reason,
    requires_manual_advance,created_at,updated_at)
    VALUES(?, 'hermes-mcs','td','synthetic','st', ?, ?, ?,1,?, ?, ?,1,4,?,?,1,1,1,1,?,NULL,1,?,?)`)
    .run(rolloutId, publicationId, H, POLICY_ID, policySha, uuid(), H, stage, status, NOW, NOW, NOW);
  return rolloutId;
}
const rolloutState = (x, rolloutId) => x.db.sqlite.prepare('SELECT current_stage,status FROM mcs_rollouts WHERE rollout_id=?').get(rolloutId);

test('console: rolloutフォームは画面のscriptからCSRF付きで送信される', { timeout: 20000 }, async t => {
  const x = await setup(t);
  const rolloutId = seedConsoleRollout(x, { stage: 'pilot', status: 'active' });
  const { sent, shown } = await submitRolloutForm(x, await rolloutHTML(x, rolloutId), 'pause');
  assert.equal(sent.length, 1, shown);
  assert.equal(sent[0].route, '/admin/v3/mcs/rollouts/pause');
  assert.notEqual(sent[0].code, 'CSRF_DENIED', 'the form must send the page CSRF token');
  // このfixtureは承認済みpolicyを持たないので、CSRFと権限の検査を通った後にrollout handlerが409で断る。
  assert.deepEqual({ status: sent[0].status, code: sent[0].code }, { status: 409, code: 'POLICY_MISMATCH' });
});

// actionの契約名(activate_self)と管理APIの経路名(activate)は違う。画面から下書きを開始できることを確かめる。
test('console: 下書きrolloutは画面のscriptからself stageを開始できる', { timeout: 20000 }, async t => {
  const x = await setup(t, { rollout: true });
  const { sha } = await seedAutoPolicy(x.db);
  const rolloutId = seedConsoleRollout(x, { stage: 'self', status: 'draft', policySha: sha });
  const { sent, shown } = await submitRolloutForm(x, await rolloutHTML(x, rolloutId), 'activate_self');
  assert.deepEqual(sent, [
    { route: '/admin/v3/mcs/rollouts/preview', status: 200, code: undefined },
    { route: '/admin/v3/mcs/rollouts/activate', status: 200, code: undefined },
  ], shown);
  assert.deepEqual({ ...rolloutState(x, rolloutId) }, { current_stage: 'self', status: 'active' });
});

// 08章: 新規対象0件で新規成功件数だけが足りないstageは、NO_NEW_TARGETSを記録する明示skipでだけ進む。
const needsNewSuccess = { stages: STAGES.map(x => ({ ...x, min_new_verified: x.stage === 'pct10' ? 1 : 0 })) };

test('console: 新規対象0件のstageは画面からNO_NEW_TARGETSの明示skipで進められる', { timeout: 20000 }, async t => {
  const x = await setup(t, { rollout: true });
  const { sha } = await seedAutoPolicy(x.db, needsNewSuccess);
  const rolloutId = seedConsoleRollout(x, { stage: 'pct10', status: 'active', policySha: sha });
  const html = await rolloutHTML(x, rolloutId);
  assert.deepEqual([...html.matchAll(/<li><code>([A-Z_]+)<\/code><\/li>/g)].map(m => m[1]), ['NO_NEW_SUCCESS']);
  const { sent, shown, dataset } = await submitRolloutForm(x, html, 'advance');
  assert.equal(dataset.reason, 'NO_NEW_TARGETS');
  assert.deepEqual(sent.map(r => [r.route, r.status]), [['/admin/v3/mcs/rollouts/preview', 200], ['/admin/v3/mcs/rollouts/advance', 200]], shown);
  assert.deepEqual({ ...rolloutState(x, rolloutId) }, { current_stage: 'pct10', status: 'awaiting_approval' });
  assert.equal(x.db.sqlite.prepare('SELECT reason FROM mcs_rollout_actions WHERE rollout_id=?').get(rolloutId).reason, 'NO_NEW_TARGETS');
});

test('console: 新規対象が残るstageにはskipを出さず、未達のまま進めない', { timeout: 20000 }, async t => {
  const x = await setup(t, { rollout: true });
  const { sha } = await seedAutoPolicy(x.db, needsNewSuccess);
  const rolloutId = seedConsoleRollout(x, { stage: 'pct10', status: 'active', policySha: sha });
  const device = uuid();
  x.db.sqlite.prepare('INSERT INTO mcs_rollout_tenants(rollout_id,tenant_id,pilot,rank,rank_sha256) VALUES(?,?,0,0,?)').run(rolloutId, 'tenant-a', H);
  x.db.sqlite.prepare(`INSERT INTO mcs_rollout_devices(rollout_id,tenant_id,installation_id,device_id,product,trust_domain,environment,stream_id,
    realm_epoch,scope,profile_sha256,device_rank,eligibility_sha256) VALUES(?,'tenant-a','installation-a',?,'hermes-mcs','td','synthetic','st',?,'{}',?,0,?)`)
    .run(rolloutId, device, REALM, H, H);
  // 同意済みの端末にして、阻害要因を新規成功件数の不足だけにする（skipの条件との差は新規対象の有無だけ）。
  seedAutoEnrollment(x.db, { tenant: 'tenant-a', installation: 'installation-a', device });
  x.db.sqlite.prepare("UPDATE mcs_auto_enrollments SET state='active',consent_id=?,consent_sha256=?,consent_raw='{}' WHERE device_id=?").run(uuid(), H, device);
  const html = await rolloutHTML(x, rolloutId);
  assert.deepEqual([...html.matchAll(/<li><code>([A-Z_]+)<\/code><\/li>/g)].map(m => m[1]), ['NO_NEW_SUCCESS']);
  assert.ok(!html.includes('NO_NEW_TARGETS'));
  const { sent, dataset } = await submitRolloutForm(x, html, 'advance');
  assert.equal(dataset.reason, 'STAGE_ACCEPTED');
  assert.deepEqual(sent.map(r => [r.route, r.status, r.code]),
    [['/admin/v3/mcs/rollouts/preview', 200, undefined], ['/admin/v3/mcs/rollouts/advance', 409, 'STAGE_NOT_READY']]);
  assert.deepEqual({ ...rolloutState(x, rolloutId) }, { current_stage: 'pct10', status: 'active' });
});

// ---- /auto 運用画面と data-auto フォーム ----
// 画面が配るscriptをそのままvmで動かし、enrollment提案・policy承認/失効・
// publication停止/再開・rollout作成の多段呼出しを実HTTP経路で確かめる。
const unesc = v => v.replaceAll('&quot;', '"').replaceAll('&#39;', "'").replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&amp;', '&');
const autoHTML = async x =>
  (await x.worker.fetch(new Request('https://console.invalid/auto', { headers: consoleHeaders(x) }), x.env)).text();
// form tagのdata-*と、selectの最初のoptionが持つdata-*を実HTMLから取り出す。
// browserが属性をdecodeして渡すのと同じく、HTML escapeはここで戻す。
function formDataset(html, kind) {
  const tag = new RegExp('<form[^>]*data-auto="' + kind + '"[^>]*>').exec(html)?.[0];
  assert.ok(tag, kind + ' form is rendered');
  return Object.fromEntries([...tag.matchAll(/data-([a-z-]+)="([^"]*)"/g)].map(m => [m[1].replace(/-(.)/g, (_, c) => c.toUpperCase()), unesc(m[2])]));
}
function firstOptionDataset(html, selectAttr) {
  const selRe = new RegExp('<select[^>]*' + selectAttr + '[^>]*>([\\s\\S]*?)</select>');
  const sel = selRe.exec(html)?.[1];
  assert.ok(sel, selectAttr + ' select is rendered');
  const opt = /<option[^>]*>/.exec(sel)?.[0];
  assert.ok(opt, selectAttr + ' has options');
  return Object.fromEntries([...opt.matchAll(/(?:value|data-([a-z-]+))="([^"]*)"/g)].map(m => [m[1] ? m[1].replace(/-(.)/g, (_, c) => c.toUpperCase()) : 'value', unesc(m[2])]));
}

async function submitAutoForm(x, html, kind, { fields = {}, selectData = {} } = {}) {
  const dataset = formDataset(html, kind);
  const button = { disabled: false }, listeners = {}, sent = [];
  let shown = '', settle; const settled = new Promise(resolve => { settle = resolve; });
  const output = { get textContent() { return shown; }, set textContent(value) { shown = value; if (sent.length) settle(); }, scrollIntoView() {} };
  const form = {
    dataset, querySelector: sel => selectData[sel] ? { selectedOptions: [{ value: selectData[sel].value, dataset: selectData[sel] }] } : button,
    querySelectorAll: () => [],
  };
  for (const [name, value] of Object.entries(fields))
    form[name] = typeof value === 'boolean' ? { checked: value } : { value, checked: false };
  const document = {
    addEventListener: (type, fn) => (listeners[type] ??= []).push(fn),
    getElementById: id => id === 'result' ? output : null,
    querySelector: selector => selector === 'meta[name="csrf"]' ? { content: /<meta name="csrf" content="([^"]*)"/.exec(html)[1] } : null,
    querySelectorAll: () => [],
  };
  const fetch = async (route, init) => {
    const response = await x.worker.fetch(new Request(new URL(route, 'https://console.invalid/'), { ...init, headers: { ...init.headers, ...consoleHeaders(x) } }), x.env);
    sent.push({ route, status: response.status, code: (await response.clone().json()).code, body: JSON.parse(init.body) });
    return response;
  };
  const script = /<script nonce="[^"]*">([\s\S]*?)<\/script>/.exec(html)[1];
  vm.runInNewContext(script, { document, fetch, crypto, FormData, URL, Blob, WeakMap, Date, JSON, Number, Object, Array, Uint8Array, Error, TextEncoder,
    setTimeout: () => 0, location: { reload() {}, href: '' }, window: {}, console });
  for (const fn of listeners.submit) await fn({ target: form, preventDefault() {} });
  await settled;
  return { sent, shown, dataset };
}

test('console: /autoはflagに応じてenrollment・policy・publication・受入票の操作面を描画する', async t => {
  const x = await setup(t);
  x.env.MCS_PUBLICATION_ENABLED = 'true';
  seedAutoEnrollment(x.db, { device: uuid() });
  await seedAutoPolicy(x.db);
  const res = await x.worker.fetch(new Request('https://console.invalid/auto', { headers: consoleHeaders(x) }), x.env);
  assert.equal(res.status, 200);
  const html = await res.text();
  for (const text of ['id="auto-enrollments"', 'id="auto-policies"', 'id="auto-publications"', 'id="auto-acceptances"', 'enrollmentを提案する', 'previewして承認する', 'href="/auto"']) assert.ok(html.includes(text), text);
});

test('console: /autoはflag OFFでは操作面を出さない', async t => {
  const x = await setup(t, { flags: false });
  const res = await x.worker.fetch(new Request('https://console.invalid/auto', { headers: consoleHeaders(x) }), x.env);
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.ok(!html.includes('enrollmentを提案する'));
  assert.ok(!html.includes('id="auto-policies"'));
});

test('console: enrollment提案は画面のscriptからscope/profile/revisionを束縛して受理される', { timeout: 20000 }, async t => {
  const x = await setup(t);
  const device = uuid();
  x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,'self','synthetic','X','active',?)").run(device, NOW);
  seedAutoEnrollment(x.db, { device });
  const { policy, sha } = await seedAutoPolicy(x.db);
  const html = await autoHTML(x);
  const devOpt = firstOptionDataset(html, 'data-auto-device');
  const polOpt = firstOptionDataset(html, 'data-auto-policy');
  assert.equal(devOpt.value, device, 'picker carries the enrollment device');
  assert.equal(polOpt.value, policy.policy_id);
  assert.equal(polOpt.sha, sha);
  const { sent, shown } = await submitAutoForm(x, html, 'enroll-propose', {
    selectData: { '[data-auto-device]': devOpt, '[data-auto-policy]': polOpt },
    fields: {
      consent_expires: new Date(NOW + 86400000).toISOString().slice(0, 16),
      win_start: '02:00', win_end: '04:00', timezone: 'Asia/Tokyo',
      wd0: false, wd1: false, wd2: true, wd3: false, wd4: false, wd5: false, wd6: false,
      max_prepare_seconds: '60', max_prepare_attempts_24h: '2', max_prepare_seconds_24h: '120',
      early_adopter: false,
    },
  });
  assert.equal(sent.length, 1, shown);
  assert.equal(sent[0].route, '/admin/v3/mcs/enrollments/propose');
  assert.equal(sent[0].status, 200, shown + ' / ' + sent[0].code);
  const body = sent[0].body;
  assert.equal(body.schema_version, 'mcs.enrollment-proposal-request.v3');
  assert.equal(body.scope.device_id, device);
  assert.equal(body.scope.realm_epoch, REALM);
  assert.equal(body.profile_sha256, PROFILE.profile_sha256);
  assert.equal(body.expected_enrollment_revision, 1);
  assert.deepEqual(body.windows, [{ weekday: 2, start_minute: 120, end_minute: 240 }]);
  assert.equal(typeof body.consent_expires_at, 'number');
  const row = x.db.sqlite.prepare('SELECT * FROM mcs_auto_enrollment_proposals WHERE proposal_id=?').get(body.proposal_id);
  assert.ok(row, 'proposal is persisted');
  assert.equal(x.db.sqlite.prepare('SELECT enrollment_revision FROM mcs_auto_enrollments WHERE device_id=?').get(device).enrollment_revision, 2, 'proposal CAS advances revision');
});

test('console: policy承認は画面のscriptからpreview→approveの2段でactiveになる', { timeout: 20000 }, async t => {
  const x = await setup(t);
  const html = await autoHTML(x);
  const policy = rolloutPolicy(1);
  const { sent, shown } = await submitAutoForm(x, html, 'policy-approve', { fields: { policy_json: JSON.stringify(policy) } });
  assert.deepEqual(sent.map(r => [r.route, r.status]), [['/admin/v3/mcs/policies/preview', 200], ['/admin/v3/mcs/policies/approve', 200]], shown + ' / ' + sent.map(r => r.code).join(','));
  const row = x.db.sqlite.prepare('SELECT active FROM mcs_auto_policy_versions WHERE policy_id=? AND policy_revision=1').get(policy.policy_id);
  assert.equal(row?.active, 1, 'policy is active after the chain');
});

test('console: policy失効は画面のscriptからpreview→revokeでactiveを落とす', { timeout: 20000 }, async t => {
  const x = await setup(t);
  const { policy } = await seedAutoPolicy(x.db);
  const html = await autoHTML(x);
  const dataset = formDataset(html, 'policy-revoke');
  assert.equal(JSON.parse(dataset.policy).policy_id, policy.policy_id, 'revoke form embeds the exact stored policy');
  const { sent, shown } = await submitAutoForm(x, html, 'policy-revoke');
  assert.deepEqual(sent.map(r => [r.route, r.status]), [['/admin/v3/mcs/policies/preview', 200], ['/admin/v3/mcs/policies/revoke', 200]], shown + ' / ' + sent.map(r => r.code).join(','));
  assert.equal(sent[0].body.action, 'revoke');
  assert.equal(x.db.sqlite.prepare('SELECT active FROM mcs_auto_policy_versions WHERE policy_id=?').get(policy.policy_id).active, 0);
});

function seedPublicationRecord(x, publicationId, { suspended = false } = {}) {
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_publications(publication_id,product,trust_domain,environment,stream_id,
    repo_id,tag,tag_oid,source_commit,request_id,request_hash,publisher_policy_sha256,publisher_identity,
    acceptance_sha256,phase,revision,fencing_token,code_seq,core_digest,target_digest,asset_set_sha256,
    github_release_id,lease_expires_at,created_at,updated_at)
    VALUES(?, 'hermes-mcs','td','synthetic','st', 1,'v1.0.0', ?, ?, ?, ?, ?, 'publisher', ?, 'registered',1,1,2, ?,?,?, NULL,?,?,?)`)
    .run(publicationId, 'b'.repeat(40), 'b'.repeat(40), uuid(), H, H, H, 'c'.repeat(64), 'c'.repeat(64), 'c'.repeat(64), NOW, NOW, NOW);
  const record = validateAutoValue({
    schema_version: 'mcs.publication-record.v3', publication_id: publicationId,
    source: { repository_id: 1, repository_owner_id: 1, tag: 'v1.0.0', tag_oid: 'b'.repeat(40), commit: 'b'.repeat(40), main_snapshot_sha: 'b'.repeat(40) },
    release: { release_id: H, code_seq: 2, source_commit: 'b'.repeat(40), artifact_sha256: H, artifact_size: 10 },
    github_release_id: 1,
    assets: [1, 2, 3, 4, 5].map(i => ({ asset_id: i, name: 'asset-' + i + '.bin', size: 10 + i, sha256: i.toString(16).padStart(64, '0') })),
    github_release_proof_sha256: H, acceptance_sha256: H, asset_set_sha256: H,
    immutable: true, registered_at: NOW, last_github_observed_at: NOW, suspended,
  }, { definition: 'PublicationRecord' });
  x.db.sqlite.prepare('INSERT INTO mcs_auto_publication_records(publication_id,repo_id,github_release_id,record_raw,record_sha256,registered_at,suspend_epoch) VALUES(?,1,1,?,?,?,0)')
    .run(publicationId, canonical(record), H, NOW);
}

test('console: publication停止・再開は画面のscriptからaction_idだけで確定する', { timeout: 20000 }, async t => {
  const x = await setup(t);
  x.env.MCS_PUBLICATION_ENABLED = 'true';
  const publicationId = uuid();
  seedPublicationRecord(x, publicationId);
  const html = await autoHTML(x);
  assert.ok(html.includes('/admin/v3/mcs/publications/' + publicationId + '/suspend'), 'suspend route is embedded');
  const { sent, shown } = await submitAutoForm(x, html, 'publication');
  assert.equal(sent.length, 1, shown);
  assert.equal(sent[0].route, '/admin/v3/mcs/publications/' + publicationId + '/suspend');
  assert.equal(sent[0].status, 200, shown + ' / ' + sent[0].code);
  assert.deepEqual(Object.keys(sent[0].body).sort(), ['action_id', 'csrf'], 'wire body is action_id only');
  const suspended = JSON.parse(x.db.sqlite.prepare('SELECT record_raw FROM mcs_auto_publication_records WHERE publication_id=?').get(publicationId).record_raw);
  assert.equal(suspended.suspended, true, 'record is suspended');
  // 停止後の再描画では再開formに変わる。
  const html2 = await autoHTML(x);
  assert.ok(html2.includes('/admin/v3/mcs/publications/' + publicationId + '/resume'), 'resume route replaces suspend');
});

test('console: rollout作成は画面のscriptからpublication/policyを束縛してdraftを作る', { timeout: 20000 }, async t => {
  const x = await setup(t, { rollout: true });
  const publicationId = uuid();
  seedPublicationRecord(x, publicationId);
  const { policy, sha } = await seedAutoPolicy(x.db);
  const res = await x.worker.fetch(new Request('https://console.invalid/rollouts', { headers: consoleHeaders(x) }), x.env);
  assert.equal(res.status, 200);
  const html = await res.text();
  const pubOpt = firstOptionDataset(html, 'data-create-publication');
  const polOpt = firstOptionDataset(html, 'data-create-policy');
  assert.equal(pubOpt.value, publicationId);
  assert.deepEqual(JSON.parse(pubOpt.scope), { product: 'hermes-mcs', environment: 'synthetic', trust_domain: 'td', stream_id: 'st' });
  const { sent, shown } = await submitAutoForm(x, html, 'rollout-create', {
    selectData: { '[data-create-publication]': pubOpt, '[data-create-policy]': polOpt },
    fields: { pilot_tenants: '' },
  });
  assert.equal(sent.length, 1, shown);
  assert.equal(sent[0].route, '/admin/v3/mcs/rollouts/create');
  assert.equal(sent[0].status, 200, shown + ' / ' + sent[0].code);
  const body = sent[0].body;
  assert.equal(body.schema_version, 'mcs.rollout-create-request.v3');
  assert.equal(body.policy_sha256, sha);
  assert.equal(body.expected_policy_revision, 1);
  const row = x.db.sqlite.prepare('SELECT status,current_stage FROM mcs_rollouts WHERE rollout_id=?').get(body.rollout_id);
  assert.deepEqual({ status: row?.status, current_stage: row?.current_stage }, { status: 'draft', current_stage: 'self' });
});

test('console: 端末詳細はv3 enrollment状態を読取り専用で表示する', async t => {
  const x = await setup(t);
  const device = uuid();
  x.db.sqlite.prepare(`INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,'self','synthetic','auto端末','active',?)`).run(device, NOW);
  seedAutoEnrollment(x.db, { device });
  const res = await x.worker.fetch(new Request('https://console.invalid/devices/' + device, { headers: consoleHeaders(x) }), x.env);
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.ok(html.includes('自動更新（v3）'), 'auto panel is rendered');
  assert.ok(html.includes('rev 1'), 'enrollment revision is shown');
  // flag OFFでは出さない。
  const x2 = await setup(t, { flags: false });
  x2.db.sqlite.prepare(`INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,'self','synthetic','auto端末','active',?)`).run(device, NOW);
  seedAutoEnrollment(x2.db, { device });
  const res2 = await x2.worker.fetch(new Request('https://console.invalid/devices/' + device, { headers: consoleHeaders(x2) }), x2.env);
  const html2 = await res2.text();
  assert.ok(!html2.includes('自動更新（v3）'), 'panel is hidden when the flag is off');
});

// acceptance登録: 受入票JSONの貼付けから署名envelope発行までを実経路で確かめる。
// lanesはfull_runのsemantics(全lane executed/success・job証拠)を満たす合成値。
const ACC_LANES = ['lint-test', 'hygiene', 'standalone-sdk', 'incident-gates', 'macos', 'hermes-integration'];
const ACC_JOB = { workflow_id: 1, run_id: 2, run_attempt: 1, job_id: 3, artifact_id: null };
const accLane = name => ({ lane: name, source_commit: 'd'.repeat(40), environment_digest: H, suite_digest: H,
  evidence_sha256: H, measured_result: 'success', coverage: 'executed', reused_from_commit: null,
  impact_review_sha256: null, resolution_evidence_sha256: null, job_ref: ACC_JOB, unexecuted_reason: null });
const b64uKeys = b => btoa(String.fromCharCode(...b)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');

test('console: 受入票の登録は画面のscriptからrequest_id付きで受理されenvelopeが発行される', { timeout: 20000 }, async t => {
  const x = await setup(t);
  x.env.MCS_PUBLICATION_ENABLED = 'true';
  x.db.sqlite.exec(sql('0032_mcs_auto_acceptances.sql'));
  const pair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const kid = await crypto.subtle.digest('SHA-256', spki).then(b => [...new Uint8Array(b)].map(v => v.toString(16).padStart(2, '0')).join(''));
  x.env.MCS_AUTO_SIGNING_KID = kid;
  x.env.MCS_AUTO_PRIVATE_KEY = JSON.stringify(await crypto.subtle.exportKey('jwk', pair.privateKey));
  x.env.MCS_AUTO_PINNED_KEYS = JSON.stringify([{ kid, purposes: ['mcs-release-acceptance-v3'], spki: b64uKeys(spki), not_before: 0, expires_at: 4102444800000 }]);
  const acceptance = {
    schema_version: 'mcs.release-acceptance.v3', acceptance_id: uuid(),
    source: { repository_id: 1429562320, repository_owner_id: 7, tag: 'v3.1.0', tag_oid: 'c'.repeat(40), commit: 'd'.repeat(40), main_snapshot_sha: 'e'.repeat(40) },
    mode: 'full_run', policy_sha256: H,
    lanes: ACC_LANES.map(accLane), release_checks_digest: H,
    unresolved_product_failures: [], accepted: true, accepted_at: NOW, approved_actor: 'acceptance-actor',
  };
  const html = await autoHTML(x);
  const { sent, shown } = await submitAutoForm(x, html, 'acceptance', { fields: { acceptance_json: JSON.stringify(acceptance) } });
  assert.equal(sent.length, 1, shown);
  assert.equal(sent[0].route, '/admin/v3/mcs/acceptances/register');
  assert.equal(sent[0].status, 200, shown + ' / ' + sent[0].code);
  assert.equal(typeof sent[0].body.request_id, 'string');
  assert.ok(sent[0].body.acceptance.acceptance_id === acceptance.acceptance_id, 'pasted document is carried verbatim');
  const row = x.db.sqlite.prepare('SELECT acceptance_sha256 FROM mcs_auto_acceptances WHERE acceptance_id=?').get(acceptance.acceptance_id);
  assert.ok(row, 'acceptance is persisted');
  assert.ok(x.db.sqlite.prepare('SELECT envelope_raw FROM mcs_auto_acceptances WHERE acceptance_id=?').get(acceptance.acceptance_id).envelope_raw.length > 0, 'signed envelope is stored');
});
