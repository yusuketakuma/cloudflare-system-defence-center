import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fleetDatabase, NOW } from './support.js';
import { AutoRepository } from '../fleet/releases/auto/repository.js';
import { createRollout, freezeRolloutCohort, planStageTargets, reconcileRolloutWaves, detectRolloutAutoPause, pilotMinimumException } from '../fleet/releases/auto/rollout.js';
import { canarySoakReady } from '../fleet/releases/auto/releases.js';
import { canonicalAuto, hashAutoV3 } from '../fleet/releases/auto/contracts.js';

const sql = n => readFileSync(new URL('../fleet/migrations/' + n, import.meta.url), 'utf8');
const H = 'a'.repeat(64);
const TENANT = 'self';
const S = { tenant: TENANT, installation: 'self', environment: 'synthetic' };
const POLICY_ID = crypto.randomUUID();
const ROLLOUT_ID = crypto.randomUUID();
const PUB_ID = crypto.randomUUID();
const uuid = () => crypto.randomUUID();
const ENV_NAME = 'synthetic';
const STREAM = 'st';
const TD = 'td';
const REALM = 'realm-1';
const INSTALL = 'inst-a';
const DEVICE = uuid();
const TENANT_A = 'tenant-a';
const PROFILE = { profile_id: 'auto-mini', profile_sha256: H, runtime_mode: 'standalone', os: 'macos', cpu: 'arm64', python: [3, 14], control_closure_sha256: 'b'.repeat(64) };
const PROFILE2 = { ...PROFILE, profile_id: 'auto-mini-2', profile_sha256: '9'.repeat(64) };
const ENV = { REALM_EPOCH: REALM, MCS_AUTO_RANKING_KEY_ID: 'rank-key-1', MCS_AUTO_RANKING_KEY: btoa('k'.repeat(32)) };
const admin = { issuer: 'https://synthetic.cloudflareaccess.com', subject: 'tenant-admin-1', expiresAt: NOW + 60000, csrfExpiresAt: NOW + 60000 };
const STAGES = ['self', 'pilot', 'pct10', 'pct50', 'general']
  .map((stage, i) => ({ stage, cumulative_basis_points: [0, 0, 1000, 5000, 10000][i], soak_ms: 3600000, min_new_verified: 0, requires_manual_advance: i < 4 }));

function rolloutPolicy(revision = 1, over = {}) {
  return {
    schema_version: 'mcs.rollout-policy.v3', policy_id: POLICY_ID, policy_revision: revision,
    product_scope: { product: 'hermes-mcs', environment: ENV_NAME, trust_domain: TD, stream_id: STREAM },
    promotion_mode: 'manual', start_self_on_registration: false, stages: STAGES,
    max_parallel_devices: 2, max_parallel_per_tenant: 1, health_interval_ms: 60000, max_health_gap_ms: 120000,
    max_health_observation_age_ms: 30000, assignment_wait_ms: 3600000, max_tenants: 10, max_devices: 100, max_profiles: 2,
    rank_key_id: 'rank-key-1', issued_at: NOW - 1000, expires_at: NOW + 86400000,
    max_wave_tenants: 2, wave_soak_ms: 3600000, tenant_canary_soak_ms: 3600000, ...over,
  };
}

function setup(t) {
  const db = fleetDatabase(); t.after(() => db.close());
  for (const m of ['0020_mcs_auto_foundation.sql', '0021_mcs_auto_rollout.sql', '0022_mcs_auto_enrollment_profile.sql',
    '0023_mcs_auto_policy_admin.sql', '0024_mcs_auto_rollout_permission.sql', '0026_mcs_auto_rollout_create.sql',
    '0029_mcs_auto_rollout_actions.sql','0036_mcs_auto_rollout_scope.sql']) db.sqlite.exec(sql(m));
  db.sqlite.prepare("INSERT INTO admin_memberships VALUES(?,?,'tenant-admin-1','operator_owner',1)").run(TENANT, admin.issuer);
  db.sqlite.prepare("INSERT INTO tenant_contracts(tenant_id,created_at,updated_at) VALUES('self',?,?)").run(NOW, NOW);
  db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at)
    VALUES('self',?,?,'tenant-admin-1','self','synthetic','installation',NULL,'release.rollout.manage',1,?,?,?,?)`)
    .run(crypto.randomUUID(), admin.issuer, REALM, NOW - 1, NOW + 86400000, NOW);
  return { db, repo: new AutoRepository(db, () => NOW, { tenant: TENANT }) };
}

async function seedPolicy(x, over = {}) {
  const policy = rolloutPolicy(1, over);
  const sha = await hashAutoV3('rollout-policy', policy);
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_policy_versions(policy_id,policy_revision,policy_raw,policy_sha256,approved_actor_ref,approval_receipt_sha256,valid_from,valid_until,active)
    VALUES(?,1,?,?,?,?,?,NULL,1)`).run(policy.policy_id, canonicalAuto(policy, { definition: 'RolloutPolicy' }), sha, H, H, NOW - 1);
  return { policy, sha };
}

function seedPublication(x, { phase = 'registered' } = {}) {
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_publications(publication_id,product,trust_domain,environment,stream_id,repo_id,tag,tag_oid,source_commit,
    request_id,request_hash,publisher_policy_sha256,publisher_identity,acceptance_sha256,phase,revision,fencing_token,code_seq,
    core_digest,target_digest,asset_set_sha256,github_release_id,lease_expires_at,created_at,updated_at)
    VALUES(?,'hermes-mcs',?,?,?,1,'v1.0.0',?,?,?,?,?,'pub',?,?,1,1,1,?,?,?,NULL,?,?,?)`)
    .run(PUB_ID, TD, ENV_NAME, STREAM, 'b'.repeat(40), 'c'.repeat(40), uuid(), H, H, H, phase,
      'd'.repeat(64), 'e'.repeat(64), 'f'.repeat(64), NOW + 60000, NOW, NOW);
}

function seedArtifact(x, { sha = '1'.repeat(64), size = 12345, status = 'ready', retention = 'release' } = {}) {
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_objects(publication_id,object_sha256,manifest_raw,manifest_sha256,size,status,revision,retention_class)
    VALUES(?,?,?, ?,?,?,1,?)`)
    .run(PUB_ID, sha, '{"kind":"bundle"}', H, size, status, retention);
}

function consentRaw(scope, { enabled = true, early = false } = {}) {
  return JSON.stringify({
    schema_version: 'mcs.standing-consent.v3', consent_id: uuid(), scope,
    profile: PROFILE, allowed_class: 'code-only-compatible', timezone: 'Asia/Tokyo',
    windows: [{ weekday: 0, start_minute: 120, end_minute: 240 }],
    max_prepare_seconds: 60, max_prepare_count_24h: 2, max_prepare_seconds_24h: 120,
    local_consent_epoch: 1, policy_epoch: 1, central_policy_id: POLICY_ID, central_policy_sha256: H,
    confirmation_receipt_id: uuid(), confirmed_at: NOW - 1000, expires_at: NOW + 86400000,
    enabled, early_adopter: early, rollout_policy_sha256: H,
  });
}

function seedEnrollment(x, { tenant = TENANT_A, device = DEVICE, pilot = 0, consent = null, state = 'active', expires = null, qual = true, profile = PROFILE } = {}) {
  const scope = { product: 'hermes-mcs', tenant, installation: INSTALL, device_id: device, realm_epoch: REALM, environment: ENV_NAME, stream_id: STREAM };
  const raw = consent ?? consentRaw(scope);
  const consentId = JSON.parse(raw).consent_id;
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_enrollments(tenant_id,installation_id,device_id,realm_epoch,product,trust_domain,environment,stream_id,
    consent_id,consent_sha256,consent_raw,profile_sha256,profile_raw,local_consent_epoch,central_policy_epoch,state,qualification_id,qualification_sha256,pilot_opt_in,enrollment_revision,expires_at,updated_at)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,1,1,?,?,?,?,?,?,?)`)
    .run(tenant, INSTALL, device, REALM, 'hermes-mcs', TD, ENV_NAME, STREAM,
      consentId, H, raw, profile.profile_sha256, canonicalAuto(profile, { definition: 'Profile' }),
      state, qual ? uuid() : null, qual ? H : null, pilot, 1, expires, NOW);
}

function createReq({ pilot_tenants = [], sha, request_id = uuid(), rollout_id = ROLLOUT_ID } = {}) {
  return {
    schema_version: 'mcs.rollout-create-request.v3', request_id, request_nonce: H,
    rollout_id,
    product_scope: { product: 'hermes-mcs', environment: ENV_NAME, trust_domain: TD, stream_id: STREAM },
    publication_id: PUB_ID, policy_id: POLICY_ID, policy_sha256: sha, expected_policy_revision: 1,
    pilot_tenants,
  };
}

const freezeBody = () => ({ rollout_id: ROLLOUT_ID });

test('rollout create: enrollment存在時は同一commitでcohort sealされる', async t => {
  const x = setup(t);
  const { sha } = await seedPolicy(x);
  seedPublication(x); seedArtifact(x);
  seedEnrollment(x, { pilot: 1 });
  seedEnrollment(x, { tenant: 'tenant-b', device: uuid(), pilot: 0 });
  const receipt = await createRollout(createReq({ pilot_tenants: [TENANT_A], sha }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(receipt.schema_version, 'mcs.rollout-admin-receipt.v3');
  assert.equal(receipt.status, 'draft'); assert.equal(receipt.stage, 'self');
  assert.match(receipt.cohort_sha256, /^[0-9a-f]{64}$/);
  assert.equal(receipt.counters.customer_total, 2);
  // 冪等replay: 同requestは同receipt内容、別requestで同rollout_idは409
  const replay = await createRollout(createReq({ pilot_tenants: [TENANT_A], sha, request_id: receipt.request_id }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(replay.cohort_sha256, receipt.cohort_sha256);
  await assert.rejects(() => createRollout(createReq({ pilot_tenants: [], sha }), { repo: x.repo, s: S, admin, now: NOW, env: ENV }), /STATE_CONFLICT|ROLLOUT_CONFLICT/);
  const tenants = x.db.sqlite.prepare('SELECT tenant_id,pilot,rank,rank_sha256 FROM mcs_rollout_tenants ORDER BY rank').all();
  assert.equal(tenants.length, 2);
  assert.equal(tenants.filter(r => r.pilot === 1).length, 1);
  const devices = x.db.sqlite.prepare('SELECT device_rank,early_adopter FROM mcs_rollout_devices ORDER BY device_rank').all();
  assert.equal(devices.length, 2);
  assert.deepEqual(devices.map(d => d.device_rank), [1, 2]);
  const rollout = x.db.sqlite.prepare('SELECT cohort_sealed,cohort_size,cohort_sha256,freeze_at,revision FROM mcs_rollouts').get();
  assert.equal(rollout.cohort_sealed, 1); assert.equal(rollout.cohort_size, 2);
  assert.equal(rollout.cohort_sha256, receipt.cohort_sha256); assert.ok(rollout.freeze_at > 0);
  // seal済みへの再freezeは拒否
  await assert.rejects(() => freezeRolloutCohort(freezeBody(), { repo: x.repo, s: S, admin, now: NOW, env: ENV }), /STATE_CONFLICT/);
});

test('rollout create: 対象0件はcohort未sealのdraft、後からfreezeできる', async t => {
  const x = setup(t);
  const { sha } = await seedPolicy(x);
  seedPublication(x); seedArtifact(x);
  const receipt = await createRollout(createReq({ sha }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(receipt.status, 'draft');
  assert.equal(receipt.cohort_sha256, null);
  assert.equal(receipt.counters.customer_total, 0);
  // enrollment追加後にfreeze
  seedEnrollment(x);
  const view = await freezeRolloutCohort(freezeBody(), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.match(view.cohort_sha256, /^[0-9a-f]{64}$/);
  assert.equal(view.counters.customer_total, 1);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_rollout_devices').get().c, 1);
  // 二重freezeは拒否
  await assert.rejects(() => freezeRolloutCohort(freezeBody(), { repo: x.repo, s: S, admin, now: NOW, env: ENV }), /STATE_CONFLICT/);
});

test('rollout create: publication未登録・scope不一致・policy不一致を拒否', async t => {
  const x = setup(t);
  const { sha } = await seedPolicy(x);
  await assert.rejects(() => createRollout(createReq({ sha }), { repo: x.repo, s: S, admin, now: NOW, env: ENV }), /PUBLICATION_NOT_READY/);
  seedPublication(x, { phase: 'reserved' });
  await assert.rejects(() => createRollout(createReq({ sha }), { repo: x.repo, s: S, admin, now: NOW, env: ENV }), /PUBLICATION_NOT_READY/);
  x.db.sqlite.prepare("UPDATE mcs_auto_publications SET phase='registered'").run();
  await assert.rejects(() => createRollout(createReq({ sha: '0'.repeat(64) }), { repo: x.repo, s: S, admin, now: NOW, env: ENV }), /POLICY_MISMATCH/);
  const bad = createReq({ sha });
  bad.product_scope = { ...bad.product_scope, stream_id: 'other' };
  await assert.rejects(() => createRollout(bad, { repo: x.repo, s: S, admin, now: NOW, env: ENV }), /POLICY_SCOPE_MISMATCH|SCOPE_MISMATCH/);
});

test('freeze: 適格外enrollmentはcohortへ入らず、全て不適格なら未sealのまま', async t => {
  const x = setup(t);
  const { sha } = await seedPolicy(x);
  seedPublication(x); seedArtifact(x);
  const receipt = await createRollout(createReq({ sha }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(receipt.cohort_sha256, null);
  // consent欠落のactive enrollmentは不適格 → freezeしても対象0件で未seal維持
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_enrollments(tenant_id,installation_id,device_id,realm_epoch,product,trust_domain,environment,stream_id,
    consent_id,consent_sha256,consent_raw,profile_sha256,profile_raw,local_consent_epoch,central_policy_epoch,state,qualification_id,qualification_sha256,pilot_opt_in,enrollment_revision,expires_at,updated_at)
    VALUES(?,?,?,?,?,?,?,?,?,NULL,NULL,?,?,1,1,'active',NULL,NULL,0,1,NULL,?)`)
    .run(TENANT_A, INSTALL, DEVICE, REALM, 'hermes-mcs', TD, ENV_NAME, STREAM,
      uuid(), PROFILE.profile_sha256, canonicalAuto(PROFILE, { definition: 'Profile' }), NOW);
  const view = await freezeRolloutCohort(freezeBody(), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(view.cohort_sha256, null);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_rollout_devices').get().c, 0);
});

test('freeze: pilot未opt-inのtenant選択は拒否', async t => {
  const x = setup(t);
  const { sha } = await seedPolicy(x);
  seedPublication(x); seedArtifact(x);
  // create時点ではenrollment無し → draft。pilot選択はcohortに無いのでPILOT_NOT_IN_COHORT
  await createRollout(createReq({ pilot_tenants: [TENANT_A], sha }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  seedEnrollment(x, { pilot: 0 }); // opt-inなし
  await assert.rejects(() => freezeRolloutCohort(freezeBody(), { repo: x.repo, s: S, admin, now: NOW, env: ENV }), /PILOT_NOT_IN_COHORT|PILOT_NOT_OPTED_IN/);
});

test('planStageTargets: stage別対象集合・canary順・wave_indexを凍結行から計算', async t => {
  const x = setup(t);
  const { sha } = await seedPolicy(x);
  seedPublication(x); seedArtifact(x);
  // tenant-a(pilot)に同profile 2台、tenant-b/cに各1台 → N=3,p=1
  seedEnrollment(x, { pilot: 1 });
  seedEnrollment(x, { device: uuid() }); // tenant-a 2台目（同profile→canaryはdevice_rank小さい方）
  seedEnrollment(x, { tenant: 'tenant-b', device: uuid() });
  seedEnrollment(x, { tenant: 'tenant-c', device: uuid() });
  await createRollout(createReq({ pilot_tenants: [TENANT_A], sha }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const ranks = new Map(x.db.sqlite.prepare('SELECT tenant_id,rank FROM mcs_rollout_tenants').all().map(r => [r.tenant_id, r.rank]));
  const nonPilotByRank = ['tenant-b', 'tenant-c'].sort((a, b) => ranks.get(a) - ranks.get(b));
  // selfはcustomer cohortを使わない
  assert.deepEqual(await planStageTargets(x.repo, ROLLOUT_ID, 'self'), { stage: 'self', tenants: [], devices: [] });
  // pilot: pilot tenantのみ、wave_index=1(契約Positiveの1-based)、canary先頭
  const pilot = await planStageTargets(x.repo, ROLLOUT_ID, 'pilot');
  assert.deepEqual(pilot.tenants.map(t => t.tenant_id), [TENANT_A]);
  assert.equal(pilot.devices.length, 2);
  assert.ok(pilot.devices.every(d => d.tenant_id === TENANT_A && d.wave_index === 1));
  assert.equal(pilot.devices.filter(d => d.canary).length, 1); // 同profileのcanaryは1台
  assert.ok(pilot.devices[0].canary);
  // pct10: cap=max(1,ceil(3/10)=1)=1 → pilotのみ
  const pct10 = await planStageTargets(x.repo, ROLLOUT_ID, 'pct10');
  assert.deepEqual(pct10.tenants.map(t => t.tenant_id), [TENANT_A]);
  // pct50: cap=max(1,ceil(3/2)=2)=2 → pilot+非pilot上位1
  const pct50 = await planStageTargets(x.repo, ROLLOUT_ID, 'pct50');
  assert.deepEqual(pct50.tenants.map(t => t.tenant_id).sort(), [TENANT_A, nonPilotByRank[0]].sort());
  // general: N=3全員、max_wave_tenants=2 → waveは{1,1,2}
  const gen = await planStageTargets(x.repo, ROLLOUT_ID, 'general');
  assert.equal(gen.tenants.length, 3);
  const waveOf = new Map(gen.tenants.map(t => [t.tenant_id, t.wave_index]));
  const waves = [...new Set(gen.tenants.map(t => t.wave_index))].sort();
  assert.deepEqual(waves, [1, 2]);
  assert.ok(gen.devices.every(d => d.wave_index === waveOf.get(d.tenant_id)));
  // 未sealは拒否: 対象0件createはcohort_sha256=nullのdraftになる
  const x2 = setup(t);
  const { sha: sha2 } = await seedPolicy(x2);
  seedPublication(x2); seedArtifact(x2);
  await createRollout(createReq({ sha: sha2 }), { repo: x2.repo, s: S, admin, now: NOW, env: ENV });
  await assert.rejects(() => planStageTargets(x2.repo, ROLLOUT_ID, 'pilot'), /COHORT_NOT_SEALED/);
});

// 08_STAGED_ROLLOUTの累積cap表: 対象tenant数はstage毎に
// pilot=p, pct10=max(p,ceil(N/10)), pct50=max(p,ceil(N/2)), general=N。
test('planStageTargets: 仕様のN/p表と累積capが一致する', async t => {
  const cases = [
    { N: 1, p: 1, want: { pilot: 1, pct10: 1, pct50: 1, general: 1 } },
    { N: 2, p: 1, want: { pilot: 1, pct10: 1, pct50: 1, general: 2 } },
    { N: 10, p: 1, want: { pilot: 1, pct10: 1, pct50: 5, general: 10 } },
    { N: 30, p: 1, want: { pilot: 1, pct10: 3, pct50: 15, general: 30 } },
    { N: 30, p: 4, want: { pilot: 4, pct10: 4, pct50: 15, general: 30 } }, // p>ceil(N/10)の例外形状
  ];
  for (const c of cases) {
    const x = setup(t);
    const { sha } = await seedPolicy(x, { max_tenants: 30, max_devices: 30 });
    seedPublication(x); seedArtifact(x);
    const pilotTenants = [];
    for (let n = 0; n < c.N; n++) {
      const tenant = `t${String(n + 1).padStart(2, '0')}`;
      const pilot = n < c.p ? 1 : 0;
      if (pilot) pilotTenants.push(tenant);
      seedEnrollment(x, { tenant, device: uuid(), pilot });
    }
    await createRollout(createReq({ pilot_tenants: pilotTenants, sha, rollout_id: uuid() }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
    const rolloutId = x.db.sqlite.prepare('SELECT rollout_id FROM mcs_rollouts').get().rollout_id;
    for (const stage of ['pilot', 'pct10', 'pct50', 'general']) {
      const plan = await planStageTargets(x.repo, rolloutId, stage);
      assert.equal(plan.tenants.length, c.want[stage], `N=${c.N} p=${c.p} stage=${stage}`);
    }
  }
});

// AT122: 同tenantに複数profileがある場合、tenant内canaryはprofile毎に
// 最小device_rankの1台ずつ(=profile数分)が先行し、残りはdevice_rank順で
// 直列に続く。profile別canaryが潰れず各profileへ適用されることを確認する。
// (device認証層の複数Mac tenant制約はAT105 notes参照 — 本試験はcohort/
// planStageTargets層のprofile別canary順序を対象とする)
test('AT122: 同tenant複数profileはprofile毎のcanaryを直列先行させる', async t => {
  const x = setup(t);
  const { sha } = await seedPolicy(x, { max_profiles: 2 });
  seedPublication(x); seedArtifact(x);
  const dP1a = uuid(), dP1b = uuid(), dP2 = uuid();
  seedEnrollment(x, { pilot: 1, device: dP1a });
  seedEnrollment(x, { pilot: 1, device: dP1b });
  seedEnrollment(x, { pilot: 1, device: dP2, profile: PROFILE2 });
  await createRollout(createReq({ pilot_tenants: [TENANT_A], sha }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const plan = await planStageTargets(x.repo, ROLLOUT_ID, 'pilot');
  assert.equal(plan.devices.length, 3);
  // canaryはprofile毎に1台ずつ = 2台。各profileの最小device_rankを持つ
  const rankOf = new Map(x.db.sqlite.prepare('SELECT device_id,device_rank,profile_sha256 FROM mcs_rollout_devices').all()
    .map(r => [r.device_id, r]));
  const canaries = plan.devices.filter(d => d.canary);
  assert.equal(canaries.length, 2);
  assert.deepEqual(new Set(canaries.map(d => d.profile_sha256)), new Set([PROFILE.profile_sha256, PROFILE2.profile_sha256]));
  for (const c of canaries) {
    const sameProfile = [...rankOf.values()].filter(r => r.profile_sha256 === c.profile_sha256);
    assert.equal(c.device_rank, Math.min(...sameProfile.map(r => r.device_rank)), `profile ${c.profile_sha256.slice(0, 8)} canaryは最小rank`);
  }
  // canaryはprofile_sha256昇順で先頭2件、残りはdevice_rank昇順で直列
  const [c1, c2, rest] = plan.devices;
  assert.ok(c1.canary && c2.canary);
  assert.ok(c1.profile_sha256 < c2.profile_sha256, 'canaryはprofile_sha256昇順');
  assert.ok(!rest.canary);
  assert.ok(plan.devices.slice(2).every((d, i, a) => i === 0 || a[i - 1].device_rank <= d.device_rank), '残りはdevice_rank昇順');
  // 全deviceが同一tenant・同一wave(直列)であること
  assert.ok(plan.devices.every(d => d.tenant_id === TENANT_A && d.wave_index === 1));
});

// AT122続き: canarySoakReady(08_STAGED_ROLLOUT「canary VERIFIED後60分の
// 連続healthyを満たしてから残りを進める」のstart/select時強制)を単体検証。
// 同tenant同profileでcanary=最小device_rankのassignmentがcompleted+healthy
// でも、healthy_since+tenant_canary_soak_ms未経過なら非canaryはfalse、
// 経過後・canary自身・soak未設定はtrueを返す。
test('AT122: canarySoakReadyはsoak未経過の非canaryを閉じ経過後に開く', async t => {
  const x = setup(t);
  const { sha } = await seedPolicy(x);
  seedPublication(x); seedArtifact(x);
  seedEnrollment(x, { pilot: 1 });
  seedEnrollment(x, { pilot: 1, device: uuid() }); // 同tenant同profile 2台目
  await createRollout(createReq({ pilot_tenants: [TENANT_A], sha }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  // enrollmentはcreate前にseed済みのためcohortはcreate時にsealされる
  const sealed = x.db.sqlite.prepare('SELECT cohort_sha256 FROM mcs_rollouts WHERE rollout_id=?').get(ROLLOUT_ID);
  const devices = x.db.sqlite.prepare('SELECT device_id,device_rank,profile_sha256 FROM mcs_rollout_devices ORDER BY device_rank').all();
  assert.equal(devices.length, 2);
  const [canaryDev, restDev] = devices;
  const asg = (dev, status, opId) => {
    const id = uuid();
    x.db.sqlite.prepare(`INSERT INTO mcs_rollout_assignments(assignment_id,rollout_id,tenant_id,installation_id,device_id,
      product,trust_domain,environment,stream_id,target_release_id,profile_sha256,assigned_stage,wave_index,cohort_sha256,
      rollout_policy_sha256,allocation_epoch,assigned_at,start_by,status,current_operation_id)
      VALUES(?,?,?,?,?,'hermes-mcs',?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
      .run(id, ROLLOUT_ID, TENANT_A, INSTALL, dev.device_id, TD, ENV_NAME, STREAM, 'd'.repeat(64),
        dev.profile_sha256, 'pilot', 1, sealed.cohort_sha256, sha, 1, NOW, null, status, opId);
    return { assignment_id: id, rollout_id: ROLLOUT_ID, tenant_id: TENANT_A, profile_sha256: dev.profile_sha256, assigned_stage: 'pilot' };
  };
  const canaryOp = uuid(), SOAK = 3600000;
  const canaryAsg = asg(canaryDev, 'completed', canaryOp);
  const restAsg = asg(restDev, 'assigned', null);
  // canaryのhealth head: healthy_since=NOW(soak未経過)
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_health_heads(tenant_id,device_id,operation_id,latest_sequence,observation_sha256,
    boot_id,runtime_generation,observed_at,received_at,healthy_since,status,last_report_receipt_sha256,revision)
    VALUES(?,?,?,1,?, 'boot',1,?,?,?,'healthy',NULL,1)`)
    .run(TENANT_A, canaryDev.device_id, canaryOp, H, NOW, NOW, NOW);
  // soak未設定→true、canary自身→true、非canary soak未経過→false
  assert.equal(await canarySoakReady(x.repo, restAsg, null, NOW), true);
  assert.equal(await canarySoakReady(x.repo, canaryAsg, SOAK, NOW), true);
  assert.equal(await canarySoakReady(x.repo, restAsg, SOAK, NOW), false);
  assert.equal(await canarySoakReady(x.repo, restAsg, SOAK, NOW + SOAK), true);
  // canaryが未completedなら非canaryはsoak値に関わらずfalse
  x.db.sqlite.prepare(`UPDATE mcs_rollout_assignments SET status='in_progress' WHERE assignment_id=?`).run(canaryAsg.assignment_id);
  assert.equal(await canarySoakReady(x.repo, restAsg, SOAK, NOW + SOAK * 2), false);
});

// 08_STAGED_ROLLOUT: p>ceil(N/10)でpct10対象がpilot集合のみとなる例外を
// Console previewへ明示するための判定。stage=pct10以外では常にnull。
test('pilotMinimumException: p>ceil(N/10)のときのみ例外情報を返す', async t => {
  const cases = [
    { N: 30, p: 4, want: { pilot: 4, tenants: 30, floor: 3 } },  // 仕様表の例外例
    { N: 4, p: 4, want: { pilot: 4, tenants: 4, floor: 1 } },
    { N: 30, p: 1, want: null },                                  // p<=floorは例外なし
    { N: 10, p: 1, want: null },                                  // p=1=floor境界
  ];
  for (const c of cases) {
    const x = setup(t);
    const { sha } = await seedPolicy(x, { max_tenants: 30, max_devices: 30 });
    seedPublication(x); seedArtifact(x);
    const pilotTenants = [];
    for (let n = 0; n < c.N; n++) {
      const tenant = `t${String(n + 1).padStart(2, '0')}`;
      if (n < c.p) pilotTenants.push(tenant);
      seedEnrollment(x, { tenant, device: uuid(), pilot: n < c.p ? 1 : 0 });
    }
    await createRollout(createReq({ pilot_tenants: pilotTenants, sha, rollout_id: uuid() }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
    const rolloutId = x.db.sqlite.prepare('SELECT rollout_id FROM mcs_rollouts').get().rollout_id;
    assert.deepEqual(await pilotMinimumException(x.repo, rolloutId, 'pct10'), c.want, `N=${c.N} p=${c.p}`);
    for (const stage of ['self', 'pilot', 'pct50', 'general']) {
      assert.equal(await pilotMinimumException(x.repo, rolloutId, stage), null, `stage=${stage}`);
    }
  }
});

// AT116: cohort seal後の新規enrollment/profile登録は凍結行へ混入しない。
// planStageTargetsはmcs_rollout_tenants/devicesの凍結行のみを読み、
// mcs_auto_enrollmentsの事後登録を参照しない構造を明示試験する。
test('freeze後の新規tenant/device/profile登録はcohort対象へ混入しない', async t => {
  const x = setup(t);
  const { sha } = await seedPolicy(x);
  seedPublication(x); seedArtifact(x);
  seedEnrollment(x, { pilot: 1 });
  seedEnrollment(x, { tenant: 'tenant-b', device: uuid(), pilot: 0 });
  await createRollout(createReq({ pilot_tenants: [TENANT_A], sha }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const rolloutId = x.db.sqlite.prepare('SELECT rollout_id FROM mcs_rollouts').get().rollout_id;
  const before = await planStageTargets(x.repo, rolloutId, 'general');
  assert.equal(before.tenants.length, 2);
  const beforeDevices = before.devices.map(d => `${d.tenant_id}/${d.device_id}`).sort();
  // freeze後の新規登録: 新tenant・既存tenantの新device・別profile_sha256のenrollment
  seedEnrollment(x, { tenant: 'tenant-c', device: uuid(), pilot: 0 });
  seedEnrollment(x, { tenant: 'tenant-b', device: uuid(), pilot: 0 });
  const scope = { product: 'hermes-mcs', tenant: 'tenant-d', installation: INSTALL, device_id: uuid(), realm_epoch: REALM, environment: ENV_NAME, stream_id: STREAM };
  const raw = consentRaw(scope);
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_enrollments(tenant_id,installation_id,device_id,realm_epoch,product,trust_domain,environment,stream_id,
    consent_id,consent_sha256,consent_raw,profile_sha256,profile_raw,local_consent_epoch,central_policy_epoch,state,qualification_id,qualification_sha256,pilot_opt_in,enrollment_revision,expires_at,updated_at)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,1,1,?,?,?,?,?,?,?)`)
    .run('tenant-d', INSTALL, scope.device_id, REALM, 'hermes-mcs', TD, ENV_NAME, STREAM,
      JSON.parse(raw).consent_id, H, raw, '9'.repeat(64), '{}', 'active', uuid(), H, 0, 1, null, NOW);
  const after = await planStageTargets(x.repo, rolloutId, 'general');
  assert.deepEqual(after.tenants.map(t => t.tenant_id).sort(), before.tenants.map(t => t.tenant_id).sort());
  assert.deepEqual(after.devices.map(d => `${d.tenant_id}/${d.device_id}`).sort(), beforeDevices);
  // registry自体は増えている(登録は受理される)がcohort凍結集合は不変
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) c FROM mcs_auto_enrollments WHERE state='active'").get().c, 5);
});

test('freeze: ranking key不一致は503でfail-closed', async t => {
  const x = setup(t);
  const { sha } = await seedPolicy(x);
  seedPublication(x); seedArtifact(x);
  await createRollout(createReq({ sha }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  seedEnrollment(x);
  const badEnv = { ...ENV, MCS_AUTO_RANKING_KEY_ID: 'other-key' };
  await assert.rejects(() => freezeRolloutCohort(freezeBody(), { repo: x.repo, s: S, admin, now: NOW, env: badEnv }), /RANKING_KEY_UNAVAILABLE/);
});

// ---- C7: admin read/preview/action ----
import { readRollouts, previewRollout, rolloutAction, activePolicy, stageEvaluation } from '../fleet/releases/auto/rollout.js';

function previewReq(rolloutId, action, over = {}) {
  return { schema_version: 'mcs.rollout-preview-request.v3', request_id: uuid(), request_nonce: H,
    rollout_id: rolloutId, action, target_stage: null, assignment_ids: [], ...over };
}
function actionReq(action, row, { preview_sha256 = null, target_stage = null, assignment_ids = [], reason_code = 'STAGE_ACCEPTED' } = {}) {
  return { schema_version: 'mcs.rollout-action-request.v3', action_id: uuid(), request_nonce: H,
    rollout_id: row.rollout_id, action, expected_revision: row.revision,
    expected_health_revision: row.health_revision, expected_authorization_epoch: row.authorization_epoch,
    preview_sha256, target_stage, assignment_ids, reason_code };
}
const rolloutRowOf = x => x.db.sqlite.prepare('SELECT * FROM mcs_rollouts').get();

async function sealedRollout(t) {
  const x = setup(t);
  const { sha } = await seedPolicy(x);
  seedPublication(x); seedArtifact(x);
  seedEnrollment(x, { pilot: 1 });
  seedEnrollment(x, { tenant: 'tenant-b', device: uuid(), pilot: 0 });
  await createRollout(createReq({ pilot_tenants: [TENANT_A], sha }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  return x;
}

test('admin read: rollout一覧と単体viewを返す', async t => {
  const x = await sealedRollout(t);
  const list = await readRollouts({ schema_version: 'mcs.rollout-read-request.v3', request_id: uuid(), request_nonce: H,
    rollout_id: null, cursor: null, limit: 10 }, { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(list.items.length, 1);
  assert.equal(list.items[0].rollout_id, ROLLOUT_ID);
  assert.equal(list.items[0].status, 'draft');
  const one = await readRollouts({ schema_version: 'mcs.rollout-read-request.v3', request_id: uuid(), request_nonce: H,
    rollout_id: ROLLOUT_ID, cursor: null, limit: 10 }, { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(one.items.length, 1);
});

test('activate_self: preview→actionでdraft→self active、replay/conflict', async t => {
  const x = await sealedRollout(t);
  const row = rolloutRowOf(x);
  const pv = await previewRollout(previewReq(ROLLOUT_ID, 'activate_self'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(pv.action, 'activate_self'); assert.equal(pv.current_status, 'draft');
  assert.ok(Array.isArray(pv.blockers));
  const req = actionReq('activate_self', row, { preview_sha256: pv.evaluation_sha256, reason_code: 'STAGE_ACCEPTED' });
  const receipt = await rolloutAction(req, { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(receipt.status, 'active'); assert.equal(receipt.stage, 'self');
  assert.equal(receipt.revision, row.revision + 1);
  // replay: 同action_id+同bytesは同receipt
  const replay = await rolloutAction(req, { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(replay.action_sha256, receipt.action_sha256);
  // preview無し・別bytes同action_idは拒否
  await assert.rejects(() => rolloutAction({ ...req, request_nonce: 'b'.repeat(64) }, { repo: x.repo, s: S, admin, now: NOW, env: ENV }), /ACTION_CONFLICT/);
  await assert.rejects(() => rolloutAction(actionReq('activate_self', rolloutRowOf(x)), { repo: x.repo, s: S, admin, now: NOW, env: ENV }), /PREVIEW_REQUIRED|STATE_CONFLICT/);
});

test('advance: active→awaiting_approval→次stage active+assignment発行', async t => {
  const x = await sealedRollout(t);
  // activate
  const r0 = rolloutRowOf(x);
  const pv0 = await previewRollout(previewReq(ROLLOUT_ID, 'activate_self'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await rolloutAction(actionReq('activate_self', r0, { preview_sha256: pv0.evaluation_sha256 }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  // self stage評価: verified 0件・min_new_verified=0なのでblockerなし→awaiting_approval
  const r1 = rolloutRowOf(x);
  const pv1 = await previewRollout(previewReq(ROLLOUT_ID, 'advance'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(pv1.target_stage, 'pilot');
  const a1 = await rolloutAction(actionReq('advance', r1, { preview_sha256: pv1.evaluation_sha256 }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(a1.status, 'awaiting_approval'); assert.equal(a1.stage, 'self');
  // awaiting_approval→pilot active: assignment発行+epoch増分
  const r2 = rolloutRowOf(x);
  const epochBefore = r2.authorization_epoch;
  const pv2 = await previewRollout(previewReq(ROLLOUT_ID, 'advance'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const a2 = await rolloutAction(actionReq('advance', r2, { preview_sha256: pv2.evaluation_sha256, target_stage: 'pilot' }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(a2.status, 'active'); assert.equal(a2.stage, 'pilot');
  assert.equal(a2.authorization_epoch, epochBefore + 1);
  const assigns = x.db.sqlite.prepare(`SELECT assigned_stage,status,wave_index FROM mcs_rollout_assignments WHERE rollout_id=?`).all(ROLLOUT_ID);
  assert.ok(assigns.length >= 1);
  assert.ok(assigns.every(a => a.assigned_stage === 'pilot' && a.status === 'assigned'));
  const waves = x.db.sqlite.prepare('SELECT stage,wave_index FROM mcs_rollout_waves WHERE rollout_id=?').all(ROLLOUT_ID);
  assert.ok(waves.length >= 1);
});

// 08章: 新規対象0件のstageはNO_NEW_TARGETSを記録して人が進められる。
// N=2,p=1ではpct10/pct50の累積capがpilot集合と一致し新規対象0件になる。
// 既割当deviceを再発行せずdevice_assigned counterも二重計上しない。
test('advance: 新規対象0件stageはassignmentを発行せずcounterを増やさない', async t => {
  const x = await sealedRollout(t); // TENANT_A(pilot,1台)+tenant-b(1台) → N=2,p=1
  const act = async (action, over = {}) => {
    const pv = await previewRollout(previewReq(ROLLOUT_ID, action), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
    return rolloutAction(actionReq(action, rolloutRowOf(x), { preview_sha256: pv.evaluation_sha256, ...over }),
      { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  };
  await act('activate_self');
  await act('advance');                       // self→awaiting_approval
  await act('advance', { target_stage: 'pilot' }); // →pilot active(1 assignment)
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_rollout_assignments').get().c, 1);
  await act('advance');                       // pilot→awaiting_approval
  // pct10: cap=max(1,ceil(2/10))=1 → pilotのみ=既割当 → 新規0件
  const aPct10 = await act('advance', { reason_code: 'NO_NEW_TARGETS' });
  assert.equal(aPct10.stage, 'pct10'); assert.equal(aPct10.status, 'active');
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_rollout_assignments').get().c, 1);
  assert.equal(aPct10.counters.device_assigned, 1); // 二重計上なし
  assert.equal(x.db.sqlite.prepare(
    `SELECT reason FROM mcs_rollout_actions WHERE rollout_id=? ORDER BY created_at DESC,rowid DESC LIMIT 1`).get(ROLLOUT_ID).reason,
    'NO_NEW_TARGETS');
  assert.equal(x.db.sqlite.prepare(`SELECT COUNT(*) c FROM mcs_rollout_waves WHERE stage='pct10'`).get().c, 0);
  await act('advance');                       // pct10→awaiting_approval
  const aPct50 = await act('advance', { reason_code: 'NO_NEW_TARGETS' }); // pct50も新規0件
  assert.equal(aPct50.stage, 'pct50');
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_rollout_assignments').get().c, 1);
  await act('advance');                       // pct50→awaiting_approval
  const aGen = await act('advance');          // →general: tenant-bの1台が新規割当
  assert.equal(aGen.stage, 'general');
  const assigns = x.db.sqlite.prepare('SELECT tenant_id,assigned_stage FROM mcs_rollout_assignments ORDER BY assigned_stage').all();
  assert.equal(assigns.length, 2);
  assert.deepEqual(assigns.map(a => a.assigned_stage).sort(), ['general', 'pilot']);
  assert.equal(aGen.counters.device_assigned, 2);
});

test('pause/resume: epoch増分・pre_pause_status復帰・cancel終端', async t => {
  const x = await sealedRollout(t);
  const r0 = rolloutRowOf(x);
  const pv0 = await previewRollout(previewReq(ROLLOUT_ID, 'activate_self'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await rolloutAction(actionReq('activate_self', r0, { preview_sha256: pv0.evaluation_sha256 }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  // pauseはpreview不要のtyped action
  const r1 = rolloutRowOf(x);
  const epoch1 = r1.authorization_epoch;
  const p = await rolloutAction(actionReq('pause', r1, { reason_code: 'OPERATOR_PAUSE' }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(p.status, 'paused');
  assert.equal(p.authorization_epoch, epoch1 + 1);
  assert.equal(rolloutRowOf(x).pause_reason, 'OPERATOR_PAUSE');
  assert.equal(rolloutRowOf(x).pre_pause_status, 'active');
  // paused中のadvanceは拒否
  await assert.rejects(() => rolloutAction(actionReq('advance', rolloutRowOf(x)), { repo: x.repo, s: S, admin, now: NOW, env: ENV }), /INVALID_TRANSITION|STATE_CONFLICT|PREVIEW_REQUIRED/);
  // resumeでactiveへ復帰
  const r2 = rolloutRowOf(x);
  const pvR = await previewRollout(previewReq(ROLLOUT_ID, 'resume'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const res = await rolloutAction(actionReq('resume', r2, { preview_sha256: pvR.evaluation_sha256, reason_code: 'CAUSE_RESOLVED' }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(res.status, 'active'); assert.equal(res.stage, 'self');
  // cancel: 未解決operation無し→即cancelled
  const r3 = rolloutRowOf(x);
  const pvC = await previewRollout(previewReq(ROLLOUT_ID, 'cancel'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const c = await rolloutAction(actionReq('cancel', r3, { preview_sha256: pvC.evaluation_sha256, reason_code: 'ROLLOUT_CANCELLED' }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(c.status, 'cancelled');
});

test('cancel: commit時点で未解決operationができたら即cancelledを拒否する', async t => {
  const x = await sealedRollout(t);
  const r0 = rolloutRowOf(x);
  const pv0 = await previewRollout(previewReq(ROLLOUT_ID, 'activate_self'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await rolloutAction(actionReq('activate_self', r0, { preview_sha256: pv0.evaluation_sha256 }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const r1 = rolloutRowOf(x);
  const pvC = await previewRollout(previewReq(ROLLOUT_ID, 'cancel'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const originalCommit = x.repo.commit.bind(x.repo);
  let injected = false;
  x.repo.commit = async (...args) => {
    if (!injected && args[3] === 'rollout_action') {
      injected = true;
      // precheck後・commit前に別requestのstartが確定した競合を再現する。
      seedAutoOp(x, { phase: 'started' });
    }
    return originalCommit(...args);
  };
  await assert.rejects(rolloutAction(actionReq('cancel', r1, { preview_sha256: pvC.evaluation_sha256, reason_code: 'ROLLOUT_CANCELLED' }),
    { repo: x.repo, s: S, admin, now: NOW, env: ENV }), e => e.status === 409);
  assert.equal(rolloutRowOf(x).status, 'active');
});

test('exclude_unstarted: assignedのみdeferred_no_grant化、in_progressは拒否', async t => {
  const x = await sealedRollout(t);
  const r0 = rolloutRowOf(x);
  const pv0 = await previewRollout(previewReq(ROLLOUT_ID, 'activate_self'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await rolloutAction(actionReq('activate_self', r0, { preview_sha256: pv0.evaluation_sha256 }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const r1 = rolloutRowOf(x);
  const pv1 = await previewRollout(previewReq(ROLLOUT_ID, 'advance'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await rolloutAction(actionReq('advance', r1, { preview_sha256: pv1.evaluation_sha256 }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const r2 = rolloutRowOf(x);
  const pv2 = await previewRollout(previewReq(ROLLOUT_ID, 'advance'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await rolloutAction(actionReq('advance', r2, { preview_sha256: pv2.evaluation_sha256, target_stage: 'pilot' }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const asg = x.db.sqlite.prepare(`SELECT assignment_id FROM mcs_rollout_assignments WHERE rollout_id=? AND status='assigned' LIMIT 1`).get(ROLLOUT_ID);
  assert.ok(asg);
  const r3 = rolloutRowOf(x);
  const pvE = await previewRollout(previewReq(ROLLOUT_ID, 'exclude_unstarted', { assignment_ids: [asg.assignment_id] }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const ex = await rolloutAction(actionReq('exclude_unstarted', r3, { preview_sha256: pvE.evaluation_sha256,
    assignment_ids: [asg.assignment_id], reason_code: 'OFFLINE_BEFORE_GRANT' }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(ex.status, 'active');
  assert.equal(x.db.sqlite.prepare('SELECT status FROM mcs_rollout_assignments WHERE assignment_id=?').get(asg.assignment_id).status, 'deferred_no_grant');
  // 同一assignmentの再excludeは拒否
  const r4 = rolloutRowOf(x);
  const pvE2 = await previewRollout(previewReq(ROLLOUT_ID, 'exclude_unstarted', { assignment_ids: [asg.assignment_id] }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await assert.rejects(() => rolloutAction(actionReq('exclude_unstarted', r4, { preview_sha256: pvE2.evaluation_sha256,
    assignment_ids: [asg.assignment_id], reason_code: 'OFFLINE_BEFORE_GRANT' }), { repo: x.repo, s: S, admin, now: NOW, env: ENV }), /ASSIGNMENT_NOT_UNSTARTED/);
});

test('wave soak: forming→active→soaking→completedで次waveを開く', async t => {
  const x = setup(t);
  const { sha } = await seedPolicy(x, { max_wave_tenants: 1 });
  seedPublication(x); seedArtifact(x);
  const devB = uuid();
  seedEnrollment(x, { pilot: 1 });
  seedEnrollment(x, { tenant: 'tenant-b', device: devB, pilot: 1 });
  await createRollout(createReq({ pilot_tenants: [TENANT_A, 'tenant-b'], sha }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const advance = async () => {
    const r = rolloutRowOf(x);
    const pv = await previewRollout(previewReq(ROLLOUT_ID, 'advance'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
    await rolloutAction(actionReq('advance', r, { preview_sha256: pv.evaluation_sha256, target_stage: r.status === 'awaiting_approval' ? 'pilot' : null }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  };
  const r0 = rolloutRowOf(x);
  const pv0 = await previewRollout(previewReq(ROLLOUT_ID, 'activate_self'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await rolloutAction(actionReq('activate_self', r0, { preview_sha256: pv0.evaluation_sha256 }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await advance(); await advance();
  assert.equal(rolloutRowOf(x).current_stage, 'pilot');
  const waves = () => x.db.sqlite.prepare(`SELECT wave_index,state FROM mcs_rollout_waves WHERE rollout_id=? AND stage='pilot' ORDER BY wave_index`).all(ROLLOUT_ID);
  assert.deepEqual(waves().map(w => w.state), ['active', 'forming']);
  // member未終端(assigned)のwaveはsoakingへ進めない(進むとselect/startが閉じる)
  assert.equal(await reconcileRolloutWaves(x.repo, TENANT, NOW), 0);
  assert.deepEqual(waves().map(w => w.state), ['active', 'forming']);
  assert.equal(await reconcileRolloutWaves(x.repo, TENANT, NOW), 0);
  assert.deepEqual(waves().map(w => w.state), ['active', 'forming']);
  // wave1 memberをverified終端化+soak済みhealthyへ
  const members = x.db.sqlite.prepare(`SELECT * FROM mcs_rollout_assignments WHERE rollout_id=? AND assigned_stage='pilot' AND wave_index=1`).all(ROLLOUT_ID);
  assert.equal(members.length, 1);
  const m = members[0], opId = uuid();
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_operations(tenant_id,device_id,operation_id,product,trust_domain,environment,stream_id,
    installation_id,realm_epoch,target_release_id,request_hash,phase,slot_held,execution_revision,revision,created_at,updated_at)
    VALUES(?,?,?,'hermes-mcs',?,?,?,?,?,?,?,'verified',0,1,1,?,?)`)
    .run(m.tenant_id, m.device_id, opId, TD, ENV_NAME, STREAM, m.installation_id, REALM, 'a'.repeat(64), 'b'.repeat(64), NOW, NOW);
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_health_heads(tenant_id,device_id,operation_id,latest_sequence,observation_sha256,boot_id,runtime_generation,observed_at,received_at,healthy_since,status,revision)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,1)`)
    .run(m.tenant_id, m.device_id, opId, 1, 'c'.repeat(64), 'boot', 1, NOW - 1000, NOW - 1000, NOW - 3700000, 'healthy');
  x.db.sqlite.prepare(`UPDATE mcs_rollout_assignments SET status='completed',current_operation_id=? WHERE assignment_id=?`).run(opId, m.assignment_id);
  // member全員終端→active→soaking→completed→次wave forming→active(1pass1遷移)
  assert.equal(await reconcileRolloutWaves(x.repo, TENANT, NOW), 1);
  assert.deepEqual(waves().map(w => w.state), ['soaking', 'forming']);
  assert.equal(await reconcileRolloutWaves(x.repo, TENANT, NOW), 1);
  assert.deepEqual(waves().map(w => w.state), ['completed', 'forming']);
  assert.equal(await reconcileRolloutWaves(x.repo, TENANT, NOW), 1);
  assert.deepEqual(waves().map(w => w.state), ['completed', 'active']);
});

const seedAutoOp = (x, { phase = 'verified', rollout = ROLLOUT_ID, updated = NOW, tenant = TENANT_A, device = DEVICE } = {}) => {
  const opId = uuid();
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_operations(tenant_id,device_id,operation_id,product,trust_domain,environment,stream_id,
    installation_id,realm_epoch,rollout_id,target_release_id,request_hash,phase,slot_held,execution_revision,revision,created_at,updated_at)
    VALUES(?,?,?,'hermes-mcs',?,?,?,?,?,?,?,?,?,0,1,1,?,?)`)
    .run(tenant, device, opId, TD, ENV_NAME, STREAM, INSTALL, REALM, rollout, 'a'.repeat(64), 'b'.repeat(64), phase, NOW, updated);
  return opId;
};

test('ROL07 auto-pause: outcome unknownでepoch増分pause・再検出しない', async t => {
  const x = await sealedRollout(t);
  const r0 = rolloutRowOf(x);
  const pv0 = await previewRollout(previewReq(ROLLOUT_ID, 'activate_self'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await rolloutAction(actionReq('activate_self', r0, { preview_sha256: pv0.evaluation_sha256 }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const before = rolloutRowOf(x);
  seedAutoOp(x, { phase: 'unknown', updated: NOW });
  assert.equal(await detectRolloutAutoPause(x.repo, TENANT, NOW), 1);
  const after = rolloutRowOf(x);
  assert.equal(after.status, 'paused'); assert.equal(after.pre_pause_status, 'active');
  assert.equal(after.pause_reason, 'ROL07_OUTCOME_UNKNOWN');
  assert.equal(after.authorization_epoch, before.authorization_epoch + 1);
  assert.equal(await detectRolloutAutoPause(x.repo, TENANT, NOW), 0);
});

test('ROL07 auto-pause: verified端末のhealth gap超過でpause、fresh healthyは対象外', async t => {
  const x = await sealedRollout(t);
  const r0 = rolloutRowOf(x);
  const pv0 = await previewRollout(previewReq(ROLLOUT_ID, 'activate_self'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await rolloutAction(actionReq('activate_self', r0, { preview_sha256: pv0.evaluation_sha256 }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  // verifiedだがhealth未着でmax_health_gap_ms(120s)超過 → gap
  seedAutoOp(x, { phase: 'verified', updated: NOW - 130000 });
  assert.equal(await detectRolloutAutoPause(x.repo, TENANT, NOW), 1);
  assert.equal(rolloutRowOf(x).pause_reason, 'ROL07_HEALTH_GAP');
});

test('ROL07 auto-pause: pre-start失敗とfresh healthはpauseしない', async t => {
  const x = await sealedRollout(t);
  const r0 = rolloutRowOf(x);
  const pv0 = await previewRollout(previewReq(ROLLOUT_ID, 'activate_self'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await rolloutAction(actionReq('activate_self', r0, { preview_sha256: pv0.evaluation_sha256 }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  // released_prestart/cancelledは単発pre-start失敗でcampaign停止対象外
  seedAutoOp(x, { phase: 'released_prestart', updated: NOW - 999999 });
  seedAutoOp(x, { phase: 'cancelled', updated: NOW - 999999 });
  // verified + fresh healthy head → gapなし
  const opId = seedAutoOp(x, { phase: 'verified', updated: NOW - 50000 });
  const m = x.db.sqlite.prepare(`SELECT * FROM mcs_rollout_assignments LIMIT 1`).get();
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_health_heads(tenant_id,device_id,operation_id,latest_sequence,observation_sha256,boot_id,runtime_generation,observed_at,received_at,healthy_since,status,revision)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,1)`)
    .run(TENANT_A, DEVICE, opId, 1, 'c'.repeat(64), 'boot', 1, NOW - 1000, NOW - 1000, NOW - 50000, 'healthy');
  assert.equal(await detectRolloutAutoPause(x.repo, TENANT, NOW), 0);
  assert.equal(rolloutRowOf(x).status, 'active');
});

// AT118: pilot stageの割当が複数profileを含むのにverified operationが
// 一部profileしか覆わない場合、stageEvaluationがPROFILE_COVERAGEを返し
// advanceを拒否する。全profile被覆後はblockerが解消することも確認する。
test('AT118: pilotが全profileを覆わない場合PROFILE_COVERAGEで昇格拒否', async t => {
  const x = setup(t);
  const { sha } = await seedPolicy(x);
  seedPublication(x); seedArtifact(x);
  seedEnrollment(x, { pilot: 1 });
  seedEnrollment(x, { tenant: 'tenant-b', device: uuid(), pilot: 1, profile: PROFILE2 });
  await createRollout(createReq({ pilot_tenants: [TENANT_A, 'tenant-b'], sha }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const advance = async () => {
    const r = rolloutRowOf(x);
    const pv = await previewRollout(previewReq(ROLLOUT_ID, 'advance'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
    await rolloutAction(actionReq('advance', r, { preview_sha256: pv.evaluation_sha256, target_stage: r.status === 'awaiting_approval' ? 'pilot' : null }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  };
  const r0 = rolloutRowOf(x);
  const pv0 = await previewRollout(previewReq(ROLLOUT_ID, 'activate_self'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await rolloutAction(actionReq('activate_self', r0, { preview_sha256: pv0.evaluation_sha256 }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await advance(); await advance();
  assert.equal(rolloutRowOf(x).current_stage, 'pilot');
  const asg = x.db.sqlite.prepare(`SELECT * FROM mcs_rollout_assignments WHERE rollout_id=? AND assigned_stage='pilot'`).all(ROLLOUT_ID);
  assert.equal(asg.length, 2);
  assert.deepEqual(new Set(asg.map(a => a.profile_sha256)), new Set([H, '9'.repeat(64)]));
  const verifyOp = (a, opId) => {
    x.db.sqlite.prepare(`INSERT INTO mcs_auto_operations(tenant_id,device_id,operation_id,product,trust_domain,environment,stream_id,
      installation_id,realm_epoch,assignment_id,rollout_id,assigned_stage,target_release_id,request_hash,phase,slot_held,execution_revision,revision,created_at,updated_at)
      VALUES(?,?,?,'hermes-mcs',?,?,?,?,?,?,?,?,?,?,'verified',0,1,1,?,?)`)
      .run(a.tenant_id, a.device_id, opId, TD, ENV_NAME, STREAM, a.installation_id, REALM,
        a.assignment_id, ROLLOUT_ID, 'pilot', 'a'.repeat(64), 'b'.repeat(64), NOW, NOW);
    x.db.sqlite.prepare(`INSERT INTO mcs_auto_health_heads(tenant_id,device_id,operation_id,latest_sequence,observation_sha256,boot_id,runtime_generation,observed_at,received_at,healthy_since,status,revision)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,1)`)
      .run(a.tenant_id, a.device_id, opId, 1, 'c'.repeat(64), 'boot', 1, NOW - 1000, NOW - 1000, NOW - 3700000, 'healthy');
  };
  const covered = asg.find(a => a.profile_sha256 === H);
  verifyOp(covered, uuid());
  const { policy } = await activePolicy(x.repo, rolloutRowOf(x), NOW);
  const ev = await stageEvaluation(x.repo, rolloutRowOf(x), policy, NOW);
  assert.ok(ev.blockers.includes('PROFILE_COVERAGE'), JSON.stringify(ev.blockers));
  const r1 = rolloutRowOf(x);
  const pv1 = await previewRollout(previewReq(ROLLOUT_ID, 'advance'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await assert.rejects(() => rolloutAction(actionReq('advance', r1, { preview_sha256: pv1.evaluation_sha256 }), { repo: x.repo, s: S, admin, now: NOW, env: ENV }), /STAGE_NOT_READY/);
  // 残profileもverified+healthyにするとblocker解消
  verifyOp(asg.find(a => a.profile_sha256 !== H), uuid());
  const ev2 = await stageEvaluation(x.repo, rolloutRowOf(x), policy, NOW);
  assert.ok(!ev2.blockers.includes('PROFILE_COVERAGE'), JSON.stringify(ev2.blockers));
});

// AT134: stage ruleの最低成功数を満たさない昇格拒否。pilotの全割当を
// 未START除外すると成功sample=0となり、min_new_verified>=1のpolicyでは
// NO_NEW_SUCCESS blockerでadvanceが拒否される。skipを成功数に数えない。
test('AT134: 全割当を未START除外すると成功sample0で昇格拒否', async t => {
  const x = setup(t);
  const stages = STAGES.map(s => s.stage === 'pilot' ? { ...s, min_new_verified: 1 } : s);
  const { sha } = await seedPolicy(x, { stages });
  seedPublication(x); seedArtifact(x);
  seedEnrollment(x, { pilot: 1 });
  seedEnrollment(x, { tenant: 'tenant-b', device: uuid(), pilot: 0 });
  await createRollout(createReq({ pilot_tenants: [TENANT_A], sha }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const r0 = rolloutRowOf(x);
  const pv0 = await previewRollout(previewReq(ROLLOUT_ID, 'activate_self'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await rolloutAction(actionReq('activate_self', r0, { preview_sha256: pv0.evaluation_sha256 }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const advance = async () => {
    const r = rolloutRowOf(x);
    const pv = await previewRollout(previewReq(ROLLOUT_ID, 'advance'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
    await rolloutAction(actionReq('advance', r, { preview_sha256: pv.evaluation_sha256, target_stage: r.status === 'awaiting_approval' ? 'pilot' : null }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  };
  await advance(); await advance();
  assert.equal(rolloutRowOf(x).current_stage, 'pilot');
  const asgs = x.db.sqlite.prepare(`SELECT assignment_id FROM mcs_rollout_assignments WHERE rollout_id=? AND assigned_stage='pilot' AND status='assigned'`).all(ROLLOUT_ID);
  assert.equal(asgs.length, 1);
  const rE = rolloutRowOf(x);
  const pvE = await previewRollout(previewReq(ROLLOUT_ID, 'exclude_unstarted', { assignment_ids: asgs.map(a => a.assignment_id) }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await rolloutAction(actionReq('exclude_unstarted', rE, { preview_sha256: pvE.evaluation_sha256,
    assignment_ids: asgs.map(a => a.assignment_id), reason_code: 'OFFLINE_BEFORE_GRANT' }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(x.db.sqlite.prepare(`SELECT COUNT(*) c FROM mcs_rollout_assignments WHERE rollout_id=? AND status='deferred_no_grant'`).get(ROLLOUT_ID).c, 1);
  const { policy } = await activePolicy(x.repo, rolloutRowOf(x), NOW);
  const ev = await stageEvaluation(x.repo, rolloutRowOf(x), policy, NOW);
  assert.ok(ev.blockers.includes('NO_NEW_SUCCESS'), JSON.stringify(ev.blockers));
  assert.equal(ev.verified, 0);
  const r1 = rolloutRowOf(x);
  const pv1 = await previewRollout(previewReq(ROLLOUT_ID, 'advance'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await assert.rejects(() => rolloutAction(actionReq('advance', r1, { preview_sha256: pv1.evaluation_sha256 }), { repo: x.repo, s: S, admin, now: NOW, env: ENV }), /STAGE_NOT_READY/);
});

// AT115: 顧客N=0ではself受入のみ可能。cohortはsealされずadvanceは
// UNSEALED_COHORTで拒否され、customer stageにもcompletedにも到達しない。
// customer_total=0の表示はself検証のみを意味し顧客配信完了を偽装しない。
test('AT115: N=0はself受入のみで顧客stageへ進めずcompletedを偽装しない', async t => {
  const x = setup(t);
  const { sha } = await seedPolicy(x);
  seedPublication(x); seedArtifact(x);
  const receipt = await createRollout(createReq({ sha }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(receipt.counters.customer_total, 0);
  assert.equal(receipt.cohort_sha256, null);
  const r0 = rolloutRowOf(x);
  const pv0 = await previewRollout(previewReq(ROLLOUT_ID, 'activate_self'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const act = await rolloutAction(actionReq('activate_self', r0, { preview_sha256: pv0.evaluation_sha256 }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(act.status, 'active');
  const mid = rolloutRowOf(x);
  assert.equal(mid.current_stage, 'self');
  assert.equal(mid.cohort_sealed, 0);
  assert.equal(mid.status, 'active');
  // advance評価はUNSEALED_COHORTを含み拒否 — 顧客stageへ進めない
  const r1 = rolloutRowOf(x);
  const pv1 = await previewRollout(previewReq(ROLLOUT_ID, 'advance'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const ev = await stageEvaluation(x.repo, rolloutRowOf(x), (await activePolicy(x.repo, rolloutRowOf(x), NOW)).policy, NOW);
  assert.ok(ev.blockers.includes('UNSEALED_COHORT'));
  await assert.rejects(() => rolloutAction(actionReq('advance', r1, { preview_sha256: pv1.evaluation_sha256 }), { repo: x.repo, s: S, admin, now: NOW, env: ENV }), /STAGE_NOT_READY/);
  assert.notEqual(rolloutRowOf(x).status, 'completed');
  assert.notEqual(rolloutRowOf(x).current_stage, 'pilot');
  // customer向けassignment/waveは一切発行されない
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_rollout_assignments WHERE rollout_id=?').get(ROLLOUT_ID).c, 0);
  // cancelで終了可能(顧客配信完了の偽装経路は存在しない)
  const r2 = rolloutRowOf(x);
  const pv2 = await previewRollout(previewReq(ROLLOUT_ID, 'cancel'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await rolloutAction(actionReq('cancel', r2, { preview_sha256: pv2.evaluation_sha256, reason_code: 'ROLLOUT_CANCELLED' }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(rolloutRowOf(x).status, 'cancelled');
});

// AT117: freezeはtenant/device INSERT+seal UPDATEの単一commitで原子的。
// commit失敗(途中crash相当)は部分行を残さず、cohort_sealed=0のまま
// retryが同じ凍結行集合から決定的に再計算する。変更registryから
// 同IDへ作り直す経路は存在しない(seal済みはSTATE_CONFLICTで拒否)。
test('AT117: freeze commit失敗は部分状態を残さずretryで収束する', async t => {
  const x = setup(t);
  const { sha } = await seedPolicy(x);
  seedPublication(x); seedArtifact(x);
  const rid = uuid();
  await createRollout(createReq({ sha, rollout_id: rid }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  seedEnrollment(x, { pilot: 1 });
  // 1回目のfreeze commitを注入失敗させる(beforeBatchは一回限り)
  x.db.beforeBatch = async () => { throw new Error('injected commit failure'); };
  await assert.rejects(() => freezeRolloutCohort({ rollout_id: rid }, { repo: x.repo, s: S, admin, now: NOW, env: ENV }));
  // 部分状態なし: sealもtenant/device行も残らない
  const r = x.db.sqlite.prepare('SELECT cohort_sealed,cohort_sha256,cohort_size FROM mcs_rollouts WHERE rollout_id=?').get(rid);
  assert.equal(r.cohort_sealed, 0); assert.equal(r.cohort_sha256, null); assert.equal(r.cohort_size, 0);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_rollout_tenants WHERE rollout_id=?').get(rid).c, 0);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_rollout_devices WHERE rollout_id=?').get(rid).c, 0);
  // retry: registryは不変なので同一cohortが決定的に確定する
  const view = await freezeRolloutCohort({ rollout_id: rid }, { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.match(view.cohort_sha256, /^[0-9a-f]{64}$/);
  assert.equal(view.counters.customer_total, 1);
  // seal後のregistry変更(失効+新規)は凍結行へ反映されない
  x.db.sqlite.prepare("UPDATE mcs_auto_enrollments SET state='revoked' WHERE tenant_id=?").run(TENANT_A);
  seedEnrollment(x, { tenant: 'tenant-b', device: uuid(), pilot: 0 });
  const frozen = x.db.sqlite.prepare('SELECT tenant_id,pilot FROM mcs_rollout_tenants WHERE rollout_id=? ORDER BY rank').all(rid);
  assert.deepEqual(frozen.map(t => t.tenant_id), [TENANT_A]);
  const plan = await planStageTargets(x.repo, rid, 'general');
  assert.deepEqual(plan.tenants.map(t => t.tenant_id), [TENANT_A]);
  // seal済みへの再freezeは拒否(同IDを変更registryから作り直さない)
  await assert.rejects(() => freezeRolloutCohort({ rollout_id: rid }, { repo: x.repo, s: S, admin, now: NOW, env: ENV }), /STATE_CONFLICT/);
});

// AT145: action commit(batch)の途中SQL失敗は全体をrollbackし、
// rollout UPDATE・evidence INSERT・action receiptの片側だけ成功を残さない。
// failSQL注入で最終INSERTを失敗させ、先行writeも巻き戻ることを確認する。
test('AT145: action commit途中のSQL失敗はbatch全体をrollbackする', async t => {
  const x = await sealedRollout(t);
  const r0 = rolloutRowOf(x);
  const pv0 = await previewRollout(previewReq(ROLLOUT_ID, 'activate_self'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  await rolloutAction(actionReq('activate_self', r0, { preview_sha256: pv0.evaluation_sha256 }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const r1 = rolloutRowOf(x);
  const pv1 = await previewRollout(previewReq(ROLLOUT_ID, 'advance'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const actionsBefore = x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_rollout_actions WHERE rollout_id=?').get(ROLLOUT_ID).c;
  x.db.failSQL = /INSERT INTO mcs_rollout_actions/;
  await assert.rejects(() => rolloutAction(actionReq('advance', r1, { preview_sha256: pv1.evaluation_sha256 }), { repo: x.repo, s: S, admin, now: NOW, env: ENV }), /SYNTHETIC_DB_FAILURE/);
  const after = rolloutRowOf(x);
  assert.equal(after.status, 'active');
  assert.equal(after.revision, r1.revision);
  assert.equal(after.health_revision, r1.health_revision);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_rollout_actions WHERE rollout_id=?').get(ROLLOUT_ID).c, actionsBefore);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_rollout_health_evidence WHERE rollout_id=?').get(ROLLOUT_ID).c, 0);
  // failSQL解除後のretryは同じpreview hashで受理される(previewは永続済み)
  const r2 = rolloutRowOf(x);
  await rolloutAction(actionReq('advance', r2, { preview_sha256: pv1.evaluation_sha256 }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.equal(rolloutRowOf(x).status, 'awaiting_approval');
});

// AT092: self/pilotで成功未観測のofflineを「未START(assignedのまま)」と
// 「開始後不明(phase=unknownのoperation)」に区別する。前者はauto-pauseも
// OUTCOME_UNKNOWN blockerも発生せずexclude_unstartedで明示除外できる。
// 後者はROL07でpause(epoch増分)し、stageEvaluationのOUTCOME_UNKNOWN
// blockerでadvance=次stageへのbatch拡大を拒否する。self stageは顧客cohortを
// 持たずoperator受入のため、本区別はpilot cohortのassignmentで検証する。
test('AT092: pilot成功未観測 — 未START offlineと開始後unknownを区別し後者で拡大停止', async t => {
  const x = setup(t);
  const { sha } = await seedPolicy(x);
  seedPublication(x); seedArtifact(x);
  const devB = uuid();
  seedEnrollment(x, { pilot: 1 });
  seedEnrollment(x, { tenant: 'tenant-b', device: devB, pilot: 1 });
  await createRollout(createReq({ pilot_tenants: [TENANT_A, 'tenant-b'], sha }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const act = async (action, { preview = {}, ...aOver } = {}) => {
    const pv = await previewRollout(previewReq(ROLLOUT_ID, action, preview), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
    return rolloutAction(actionReq(action, rolloutRowOf(x), { preview_sha256: pv.evaluation_sha256, ...aOver }),
      { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  };
  await act('activate_self');
  await act('advance');
  await act('advance', { target_stage: 'pilot' });
  assert.equal(rolloutRowOf(x).current_stage, 'pilot');
  const asgs = x.db.sqlite.prepare(`SELECT * FROM mcs_rollout_assignments WHERE rollout_id=? AND assigned_stage='pilot' ORDER BY tenant_id`).all(ROLLOUT_ID);
  assert.equal(asgs.length, 2);
  const asgNever = asgs.find(a => a.tenant_id === TENANT_A);
  const asgUnknown = asgs.find(a => a.tenant_id === 'tenant-b');
  // 未START offline: operation行なし・status='assigned'のまま → pauseもblockerも無し
  assert.equal(await detectRolloutAutoPause(x.repo, TENANT, NOW), 0);
  assert.equal(rolloutRowOf(x).status, 'active');
  const { policy } = await activePolicy(x.repo, rolloutRowOf(x), NOW);
  const evIdle = await stageEvaluation(x.repo, rolloutRowOf(x), policy, NOW);
  assert.ok(!evIdle.blockers.includes('OUTCOME_UNKNOWN'), JSON.stringify(evIdle.blockers));
  assert.ok(!evIdle.blockers.includes('ACTIVE_GRANTS'), JSON.stringify(evIdle.blockers));
  // 未STARTはexclude_unstartedでoffline-before-grantとして明示除外できる
  await act('exclude_unstarted', { preview: { assignment_ids: [asgNever.assignment_id] },
    assignment_ids: [asgNever.assignment_id], reason_code: 'OFFLINE_BEFORE_GRANT' });
  assert.equal(x.db.sqlite.prepare('SELECT status FROM mcs_rollout_assignments WHERE assignment_id=?').get(asgNever.assignment_id).status, 'deferred_no_grant');
  // 開始後unknown: grant発行済みdeviceがoffline→outcome不明のoperation
  const opId = uuid();
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_operations(tenant_id,device_id,operation_id,product,trust_domain,environment,stream_id,
    installation_id,realm_epoch,assignment_id,rollout_id,assigned_stage,target_release_id,request_hash,phase,slot_held,execution_revision,revision,created_at,updated_at)
    VALUES(?,?,?,'hermes-mcs',?,?,?,?,?,?,?,?,?,?,'unknown',0,1,1,?,?)`)
    .run('tenant-b', devB, opId, TD, ENV_NAME, STREAM, INSTALL, REALM,
      asgUnknown.assignment_id, ROLLOUT_ID, 'pilot', 'd'.repeat(64), 'b'.repeat(64), NOW, NOW);
  x.db.sqlite.prepare(`UPDATE mcs_rollout_assignments SET status='in_progress',current_operation_id=? WHERE assignment_id=?`).run(opId, asgUnknown.assignment_id);
  // activeのままadvance評価 → OUTCOME_UNKNOWNでSTAGE_NOT_READY(batch拡大停止)
  const r1 = rolloutRowOf(x);
  const pv1 = await previewRollout(previewReq(ROLLOUT_ID, 'advance'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.ok(pv1.blockers.includes('OUTCOME_UNKNOWN'), JSON.stringify(pv1.blockers));
  await assert.rejects(() => rolloutAction(actionReq('advance', r1, { preview_sha256: pv1.evaluation_sha256, target_stage: 'pct10' }),
    { repo: x.repo, s: S, admin, now: NOW, env: ENV }), /STAGE_NOT_READY/);
  // ROL07 auto-pause: epoch増分・ROL07_OUTCOME_UNKNOWNでpausedへ
  assert.equal(await detectRolloutAutoPause(x.repo, TENANT, NOW), 1);
  const paused = rolloutRowOf(x);
  assert.equal(paused.status, 'paused');
  assert.equal(paused.pause_reason, 'ROL07_OUTCOME_UNKNOWN');
  assert.equal(paused.authorization_epoch, r1.authorization_epoch + 1);
  // paused後のadvanceも拒否・再検出で二重pauseしない
  const r2 = rolloutRowOf(x);
  const pv2 = await previewRollout(previewReq(ROLLOUT_ID, 'advance'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.ok(pv2.blockers.includes('OUTCOME_UNKNOWN'));
  await assert.rejects(() => rolloutAction(actionReq('advance', r2, { preview_sha256: pv2.evaluation_sha256, target_stage: 'pct10' }),
    { repo: x.repo, s: S, admin, now: NOW, env: ENV }), /INVALID_TRANSITION/);
  assert.equal(await detectRolloutAutoPause(x.repo, TENANT, NOW), 0);
});

// AT093: freeze後のcohort増減(失効・新規登録)は凍結行・stage plan・発行済
// assignment/targetを変えない。stage進行で新規memberへassignmentを発行せず、
// 失効memberの既存assignmentもtargetを維持する。assignment_idは
// (rollout,tenant,installation,device,profile)から決定的導出で二重発行しない。
test('AT093: freeze後のcohort増減は凍結assignment/targetを維持し新規memberを割当てない', async t => {
  const x = setup(t);
  const { sha } = await seedPolicy(x);
  seedPublication(x); seedArtifact(x);
  const devB = uuid(), devC = uuid();
  seedEnrollment(x, { pilot: 1 });
  seedEnrollment(x, { tenant: 'tenant-b', device: devB, pilot: 0 });
  seedEnrollment(x, { tenant: 'tenant-c', device: devC, pilot: 0 });
  await createRollout(createReq({ pilot_tenants: [TENANT_A], sha }), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  const frozenTenants = () => x.db.sqlite.prepare('SELECT tenant_id,pilot,rank FROM mcs_rollout_tenants WHERE rollout_id=? ORDER BY rank').all(ROLLOUT_ID);
  const frozenDevices = () => x.db.sqlite.prepare('SELECT tenant_id,installation_id,device_id,profile_sha256,device_rank FROM mcs_rollout_devices WHERE rollout_id=? ORDER BY tenant_id,device_id').all(ROLLOUT_ID);
  const planKeys = p => ({ tenants: p.tenants.map(t => t.tenant_id).sort(),
    devices: p.devices.map(d => `${d.tenant_id}/${d.device_id}/${d.profile_sha256}`).sort() });
  const tenantsBefore = frozenTenants(), devicesBefore = frozenDevices();
  const planBefore = planKeys(await planStageTargets(x.repo, ROLLOUT_ID, 'general'));
  assert.equal(tenantsBefore.length, 3);
  assert.equal(devicesBefore.length, 3);
  // freeze後のcohort増加: 新tenant・既存tenantの追加device(凍結対象外)
  seedEnrollment(x, { tenant: 'tenant-d', device: uuid(), pilot: 0 });
  seedEnrollment(x, { tenant: 'tenant-e', device: uuid(), pilot: 0 });
  seedEnrollment(x, { tenant: TENANT_A, device: uuid(), pilot: 0 });
  // 凍結行とplanは登録増加の影響を受けない
  assert.deepEqual(frozenTenants(), tenantsBefore);
  assert.deepEqual(frozenDevices(), devicesBefore);
  assert.deepEqual(planKeys(await planStageTargets(x.repo, ROLLOUT_ID, 'general')), planBefore);
  const act = async (action, { preview = {}, ...aOver } = {}) => {
    const pv = await previewRollout(previewReq(ROLLOUT_ID, action, preview), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
    return rolloutAction(actionReq(action, rolloutRowOf(x), { preview_sha256: pv.evaluation_sha256, ...aOver }),
      { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  };
  const STAGE_ORDER = ['self', 'pilot', 'pct10', 'pct50', 'general'];
  const advanceTo = async target => {
    while (rolloutRowOf(x).current_stage !== target) {
      const r = rolloutRowOf(x);
      const awaiting = r.status === 'awaiting_approval';
      const next = STAGE_ORDER[STAGE_ORDER.indexOf(r.current_stage) + 1];
      await act('advance', { target_stage: awaiting ? next : null,
        reason_code: awaiting && next === 'pct10' ? 'NO_NEW_TARGETS' : 'STAGE_ACCEPTED' });
    }
  };
  await act('activate_self');
  await advanceTo('pilot');
  await advanceTo('pct10');
  await advanceTo('pct50');
  await advanceTo('general');
  assert.equal(rolloutRowOf(x).current_stage, 'general');
  const checkAssignments = rows => {
    assert.equal(rows.length, 3);
    const rollout = rolloutRowOf(x);
    const frozenKeys = new Set(devicesBefore.map(d => `${d.tenant_id}/${d.installation_id}/${d.device_id}`));
    for (const a of rows) {
      assert.ok(frozenKeys.has(`${a.tenant_id}/${a.installation_id}/${a.device_id}`), `${a.tenant_id}/${a.device_id}`);
      assert.equal(a.target_release_id, rollout.target_release_id);
      assert.equal(a.cohort_sha256, rollout.cohort_sha256);
      assert.equal(a.rollout_policy_sha256, rollout.rollout_policy_sha256);
      assert.equal(a.status, 'assigned');
    }
    assert.equal(new Set(rows.map(a => a.assignment_id)).size, 3);
    const outsiders = x.db.sqlite.prepare(`SELECT COUNT(*) c FROM mcs_rollout_assignments a
      JOIN mcs_auto_enrollments e ON e.tenant_id=a.tenant_id AND e.device_id=a.device_id
      WHERE a.rollout_id=? AND e.tenant_id IN ('tenant-d','tenant-e','tenant-f')`).get(ROLLOUT_ID).c;
    assert.equal(outsiders, 0);
  };
  checkAssignments(x.db.sqlite.prepare('SELECT * FROM mcs_rollout_assignments WHERE rollout_id=?').all(ROLLOUT_ID));
  // 途中のcohort減少: tenant-bのenrollment失効+さらに新規登録
  x.db.sqlite.prepare("UPDATE mcs_auto_enrollments SET state='revoked' WHERE tenant_id='tenant-b'").run();
  seedEnrollment(x, { tenant: 'tenant-f', device: uuid(), pilot: 0 });
  // 凍結行・plan・発行済assignmentは不変(失効memberもtarget維持)
  assert.deepEqual(frozenTenants(), tenantsBefore);
  assert.deepEqual(frozenDevices(), devicesBefore);
  assert.deepEqual(planKeys(await planStageTargets(x.repo, ROLLOUT_ID, 'general')), planBefore);
  checkAssignments(x.db.sqlite.prepare('SELECT * FROM mcs_rollout_assignments WHERE rollout_id=?').all(ROLLOUT_ID));
  // 失効memberを含むcohortでは拡大しない: CONSENT_HOLDでadvance拒否
  const { policy } = await activePolicy(x.repo, rolloutRowOf(x), NOW);
  const ev = await stageEvaluation(x.repo, rolloutRowOf(x), policy, NOW);
  assert.ok(ev.blockers.includes('CONSENT_HOLD'), JSON.stringify(ev.blockers));
  const r1 = rolloutRowOf(x);
  const pv1 = await previewRollout(previewReq(ROLLOUT_ID, 'advance'), { repo: x.repo, s: S, admin, now: NOW, env: ENV });
  assert.ok(pv1.blockers.includes('CONSENT_HOLD'));
  await assert.rejects(() => rolloutAction(actionReq('advance', r1, { preview_sha256: pv1.evaluation_sha256 }),
    { repo: x.repo, s: S, admin, now: NOW, env: ENV }), /STAGE_NOT_READY/);
});
