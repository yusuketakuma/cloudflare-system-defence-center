import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fleetDatabase, NOW, KEY, fleetEnv, fleetRequest } from './support.js';
import { digest } from '../src/security.js';
import { encryptKey, bytes } from '../fleet/crypto.js';
import { canonical } from '../fleet/support/contracts.js';
import { hashAutoV3, canonicalAuto, validateAutoValue } from '../fleet/releases/auto/contracts.js';
import { hashReleaseCore, hashReleaseManifest } from '../fleet/releases/contracts.js';
import { signAutoPayload, verifyAutoEnvelope } from '../fleet/releases/auto/signatures.js';
import { createAutoBroker } from '../fleet/releases/auto/broker.js';

// I2(CSDC側): 実HMAC device認証→broker fetch→署名envelope応答までの結合経路。
// MCS側transport実装が無くても、中央routeが契約通り応答することを証明する。
const sql = n => readFileSync(new URL('../fleet/migrations/' + n, import.meta.url), 'utf8');
const H = 'a'.repeat(64), H2 = 'b'.repeat(64), H3 = 'c'.repeat(64);
const TENANT = 'self', INSTALL = 'self', ENV_NAME = 'synthetic', STREAM = 'st', TD = 'td', REALM = 'realm-1';
const DEVICE = crypto.randomUUID(), KEY_ID = crypto.randomUUID();
const PUB_ID = crypto.randomUUID(), ROLLOUT_ID = crypto.randomUUID(), ASSIGNMENT_ID = crypto.randomUUID();
const POLICY_ID = crypto.randomUUID(), COHORT_ID = crypto.randomUUID();
const COMMIT = 'd'.repeat(40), PROOF = 'e'.repeat(64);
const uuid = () => crypto.randomUUID();
const b64u = b => btoa(String.fromCharCode(...b)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const SCOPE = { product: 'hermes-mcs', tenant: TENANT, installation: INSTALL, device_id: DEVICE, realm_epoch: REALM, environment: ENV_NAME, stream_id: STREAM };
const PRODUCT_SCOPE = { product: 'hermes-mcs', environment: ENV_NAME, trust_domain: TD, stream_id: STREAM };
const PROFILE = { profile_id: 'auto-mini', profile_sha256: H, runtime_mode: 'standalone', os: 'macos', cpu: 'arm64', python: [3, 14], control_closure_sha256: 'f'.repeat(64) };
const CORE = { schema_version: 'sdc.release.core.v1', code_seq: 2, commit: COMMIT,
  artifact: { sha256: '1'.repeat(64), size: 4096 }, lock: { sha256: H2 }, schema: { target: 1 } };
const ATTESTATION = { schema_version: 'sdc.release.attestation.v1', release_id: '0'.repeat(64), core: {}, issued_at: NOW - 1000 };
const refFor = seq => ({ release_id: '9'.repeat(64), code_seq: seq, source_commit: '8'.repeat(40), artifact_sha256: '7'.repeat(64), artifact_size: 100 });
const IDENT = { device_id: DEVICE, key_id: KEY_ID };

async function signing() {
  const pair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const kid = await digest(spki);
  return { kid, privateJwk: await crypto.subtle.exportKey('jwk', pair.privateKey),
    pins: [{ kid, purposes: ['mcs-auto-offer-v3', 'mcs-auto-compatibility-v3', 'mcs-auto-grant-v3', 'mcs-auto-ack-v3',
      'mcs-auto-status-v3', 'mcs-auto-health-ack-v3', 'mcs-rollout-policy-v3'], spki: b64u(spki), not_before: 0, expires_at: 4102444800000 }] };
}

async function setup(t) {
  const db = fleetDatabase(); t.after(() => db.close());
  for (const m of ['0018_releases.sql', '0019_release_apply.sql',
    '0020_mcs_auto_foundation.sql', '0021_mcs_auto_rollout.sql', '0022_mcs_auto_enrollment_profile.sql',
    '0023_mcs_auto_policy_admin.sql', '0025_mcs_auto_publication_request.sql', '0026_mcs_auto_rollout_create.sql',
    '0027_mcs_auto_publication_finalize.sql', '0028_mcs_auto_select_requests.sql', '0029_mcs_auto_rollout_actions.sql','0036_mcs_auto_rollout_scope.sql']) db.sqlite.exec(sql(m));
  db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,?,'synthetic','Synthetic','active',?)")
    .run(TENANT, DEVICE, INSTALL, NOW);
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(REALM);
  const ciphertext = await encryptKey(fleetEnv(db), { tenant: TENANT, environment: ENV_NAME }, DEVICE, KEY_ID, KEY);
  db.sqlite.prepare(`INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch)
    VALUES(?,?,?,1,'active',?,?,?,?,?)`).run(TENANT, DEVICE, KEY_ID, ciphertext, 'synthetic-1', await digest(bytes(KEY)), NOW, REALM);
  const sign = await signing();
  const env = { ...fleetEnv(db), SUPPORT_HOST: 'support.invalid', SUPPORT_ENABLED: 'true', RELEASE_ENABLED: 'true',
    REALM_EPOCH: REALM, MCS_AUTO_ENABLED: 'true', MCS_AUTO_ENROLLMENT_ENABLED: 'true',
    MCS_AUTO_SIGNING_KID: sign.kid, MCS_AUTO_PRIVATE_KEY: JSON.stringify(sign.privateJwk), MCS_AUTO_PINNED_KEYS: JSON.stringify(sign.pins) };
  return { db, env, sign };
}

async function seedPolicy(db) {
  const policy = { schema_version: 'mcs.rollout-policy.v3', policy_id: POLICY_ID, policy_revision: 1,
    product_scope: PRODUCT_SCOPE, promotion_mode: 'manual', start_self_on_registration: false,
    stages: ['self', 'pilot', 'pct10', 'pct50', 'general'].map((stage, i) => ({ stage, cumulative_basis_points: [0, 0, 1000, 5000, 10000][i], soak_ms: 3600000, min_new_verified: 0, requires_manual_advance: i < 4 })),
    max_parallel_devices: 2, max_parallel_per_tenant: 1, health_interval_ms: 60000, max_health_gap_ms: 120000,
    max_health_observation_age_ms: 30000, assignment_wait_ms: 3600000, max_tenants: 10, max_devices: 100, max_profiles: 2,
    rank_key_id: 'rank-key-1', issued_at: NOW - 1000, expires_at: NOW + 86400000,
    max_wave_tenants: 2, wave_soak_ms: 3600000, tenant_canary_soak_ms: 3600000 };
  const sha = await hashAutoV3('rollout-policy', policy);
  db.sqlite.prepare(`INSERT INTO mcs_auto_policy_versions(policy_id,policy_revision,policy_raw,policy_sha256,approved_actor_ref,approval_receipt_sha256,valid_from,valid_until,active)
    VALUES(?,1,?,?,?,?,?,NULL,1)`).run(policy.policy_id, canonicalAuto(policy, { definition: 'RolloutPolicy' }), sha, H3, H3, NOW - 1);
  return sha;
}

async function seedConsent(db, policySha) {
  const consentId = uuid();
  const consent = validateAutoValue({
    schema_version: 'mcs.standing-consent.v3', consent_id: consentId, scope: SCOPE, profile: PROFILE,
    allowed_class: 'code-only-compatible', timezone: 'Asia/Tokyo',
    windows: [{ weekday: 0, start_minute: 120, end_minute: 240 }],
    max_prepare_seconds: 60, max_prepare_count_24h: 2, max_prepare_seconds_24h: 120,
    local_consent_epoch: 1, policy_epoch: 1, central_policy_id: POLICY_ID, central_policy_sha256: policySha,
    confirmation_receipt_id: uuid(), confirmed_at: NOW - 1000, expires_at: NOW + 86400000,
    enabled: true, early_adopter: false, rollout_policy_sha256: policySha,
  }, { definition: 'StandingConsent' });
  const consentSha = await hashAutoV3('standing-consent', consent);
  db.sqlite.prepare(`INSERT INTO mcs_auto_enrollments(tenant_id,installation_id,device_id,realm_epoch,product,trust_domain,environment,stream_id,
    consent_id,consent_sha256,consent_raw,profile_sha256,profile_raw,local_consent_epoch,central_policy_epoch,state,qualification_id,qualification_sha256,pilot_opt_in,enrollment_revision,expires_at,updated_at)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,1,1,'active',?,?,0,1,NULL,?)`)
    .run(TENANT, INSTALL, DEVICE, REALM, 'hermes-mcs', TD, ENV_NAME, STREAM,
      consentId, consentSha, canonicalAuto(consent, { definition: 'StandingConsent' }),
      PROFILE.profile_sha256, canonicalAuto(PROFILE, { definition: 'Profile' }), uuid(), H3, NOW);
  return consentId;
}

async function seedPublication(db, releaseId) {
  db.sqlite.prepare(`INSERT INTO mcs_auto_publications(publication_id,product,trust_domain,environment,stream_id,repo_id,tag,tag_oid,source_commit,
    request_id,request_hash,publisher_policy_sha256,publisher_identity,acceptance_sha256,phase,revision,fencing_token,code_seq,
    core_digest,target_digest,asset_set_sha256,github_release_id,lease_expires_at,created_at,updated_at)
    VALUES(?,'hermes-mcs',?,?,?,1,'v2.0.0',?,?,?,?,?,'pub',?,'registered',1,1,2,?,?,?,NULL,?,?,?)`)
    .run(PUB_ID, TD, ENV_NAME, STREAM, 'b'.repeat(40), COMMIT, uuid(), H3, H3, H3, releaseId, H3, H3, NOW + 60000, NOW, NOW);
  const release = { release_id: releaseId, code_seq: 2, source_commit: COMMIT, artifact_sha256: CORE.artifact.sha256, artifact_size: CORE.artifact.size };
  const record = validateAutoValue({
    schema_version: 'mcs.publication-record.v3', publication_id: PUB_ID,
    source: { repository_id: 1, repository_owner_id: 1, tag: 'v2.0.0', tag_oid: COMMIT, commit: COMMIT, main_snapshot_sha: COMMIT },
    release, github_release_id: 1,
    assets: [1, 2, 3, 4, 5].map(i => ({ asset_id: i, name: `asset-${i}.bin`, size: 10 + i, sha256: i.toString(16).padStart(64, '0') })),
    github_release_proof_sha256: PROOF, acceptance_sha256: H3, asset_set_sha256: H3,
    immutable: true, registered_at: NOW - 1000, last_github_observed_at: NOW - 1000, suspended: false,
  }, { definition: 'PublicationRecord' });
  db.sqlite.prepare(`INSERT INTO mcs_auto_publication_records(publication_id,repo_id,github_release_id,record_raw,record_sha256,registered_at,suspend_epoch)
    VALUES(?,1,1,?,?,?,0)`).run(PUB_ID, canonicalAuto(record, { definition: 'PublicationRecord' }), await digest(canonical(record)), NOW);
  return release;
}

async function seedAssets(db, sign, release) {
  const envelopes = [await signAutoPayload({
    schema_version: 'mcs.compatibility.v3', scope: PRODUCT_SCOPE, target: release, profile: PROFILE,
    bases: [{ base_release_id: '6'.repeat(64), base_commit: '5'.repeat(40), base_schema: 1, base_profile_sha256: PROFILE.profile_sha256,
      config_contract_sha256: H2, data_contract_sha256: H3, control_closure_sha256: PROFILE.control_closure_sha256 }],
    target_schema: 1, allowed_class: 'code-only-compatible',
    config_contract_sha256: H2, data_contract_sha256: H3, classification_evidence_sha256: H2,
    db_migration: false, runtime_change: false, configuration_change: false, authorization_expansion: false, issued_at: NOW - 1000,
  }, { purpose: 'mcs-auto-compatibility-v3', ...sign, now: NOW })];
  for (const [name, text] of [
    ['release-core.json', canonical(CORE)],
    ['release-attestation.initial.json', canonical(ATTESTATION)],
    ['compatibility.json', canonical(envelopes)],
  ]) {
    const bytes = new TextEncoder().encode(text);
    db.sqlite.prepare('INSERT INTO mcs_auto_publication_assets(publication_id,asset_name,object_sha256,size,bytes) VALUES(?,?,?,?,?)')
      .run(PUB_ID, name, await digest(bytes), bytes.length, text);
  }
  return envelopes;
}

async function seedRolloutState(db, policySha, releaseId) {
  db.sqlite.prepare(`INSERT INTO mcs_rollouts(rollout_id,product,trust_domain,environment,stream_id,publication_id,target_release_id,
    rollout_policy_id,rollout_policy_revision,rollout_policy_sha256,cohort_id,cohort_sha256,cohort_sealed,cohort_size,current_stage,status,
    revision,authorization_epoch,allocation_epoch,health_revision,freeze_at,pause_reason,requires_manual_advance,created_at,updated_at)
    VALUES(?,'hermes-mcs',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(ROLLOUT_ID, TD, ENV_NAME, STREAM, PUB_ID, releaseId, POLICY_ID, 1, policySha, COHORT_ID, H3, 1, 1,
      'self', 'active', 1, 1, 1, 1, NOW, null, 0, NOW, NOW);
  db.sqlite.prepare('INSERT INTO mcs_rollout_waves(rollout_id,stage,wave_index,member_set_sha256,state,revision,soak_until) VALUES(?,?,?,?,?,1,NULL)')
    .run(ROLLOUT_ID, 'self', 1, H3, 'active');
  db.sqlite.prepare(`INSERT INTO mcs_rollout_assignments(assignment_id,rollout_id,tenant_id,installation_id,device_id,
    product,trust_domain,environment,stream_id,target_release_id,profile_sha256,assigned_stage,wave_index,cohort_sha256,
    rollout_policy_sha256,allocation_epoch,assigned_at,start_by,status,current_operation_id)
    VALUES(?,?,?,?,?,'hermes-mcs',?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(ASSIGNMENT_ID, ROLLOUT_ID, TENANT, INSTALL, DEVICE, TD, ENV_NAME, STREAM, releaseId, PROFILE.profile_sha256,
      'self', 1, H3, policySha, 1, NOW, null, 'assigned', null);
}

async function fullFixture(t) {
  const x = await setup(t);
  const policySha = await seedPolicy(x.db);
  const consentId = await seedConsent(x.db, policySha);
  const releaseId = await hashReleaseCore(CORE);
  const release = await seedPublication(x.db, releaseId);
  await seedAssets(x.db, x.sign, release);
  await seedRolloutState(x.db, policySha, releaseId);
  const broker = createAutoBroker(() => NOW);
  const hit = async (path, body, e = x.env) => {
    const res = await broker.fetch(await fleetRequest(path, body, IDENT, { now: NOW, host: 'support.invalid' }), e);
    return { status: res.status, data: await res.json().catch(() => null) };
  };
  return { ...x, policySha, consentId, releaseId, release, broker, hit };
}

const selectReq = (f, over = {}) => ({ schema_version: 'mcs.selection-request.v3', request_id: uuid(), request_nonce: H2, scope: SCOPE, profile: PROFILE,
  current_release: refFor(1), verified_release: refFor(1), consent_id: f.consentId,
  local_consent_epoch: 1, policy_epoch: 1, runtime_generation: 1, ...over });
const metaReq = (releaseId, kind, over = {}) => ({ schema_version: 'mcs.metadata-request.v3', request_id: uuid(), request_nonce: H2,
  scope: SCOPE, release_id: releaseId, kind, profile_sha256: PROFILE.profile_sha256, ...over });

async function startReqFor(f) {
  const row = f.db.sqlite.prepare("SELECT bytes FROM mcs_auto_publication_assets WHERE publication_id=? AND asset_name='compatibility.json'").get(PUB_ID);
  const compatPayload = await verifyAutoEnvelope(JSON.parse(row.bytes)[0],
    { purpose: 'mcs-auto-compatibility-v3', pins: f.sign.pins, now: NOW, expected: { schema_version: 'mcs.compatibility.v3' } });
  const compatSha = await hashAutoV3('compatibility', compatPayload);
  const manifestDigest = await hashReleaseManifest(ATTESTATION);
  const rolloutBinding = { rollout_id: ROLLOUT_ID, assignment_id: ASSIGNMENT_ID, policy_sha256: f.policySha,
    cohort_sha256: H3, allocation_epoch: 1, authorization_epoch: 1, stage: 'self', wave_index: 1 };
  const preflight = { schema_version: 'mcs.prepared-public.v3', local_preflight_id: uuid(), local_backup_evidence_id: uuid(),
    current_release: refFor(1), target_release: f.release, profile_sha256: PROFILE.profile_sha256,
    control_closure_sha256: PROFILE.control_closure_sha256, config_contract_sha256: H2, data_contract_sha256: H3,
    installed_schema: 1, prepare_nonce: H2, execution_revision: 1, runtime_generation: 1, boot_id: H3,
    resources_verified: true, observed_at: NOW - 1000, rollout: rolloutBinding };
  const preflightSha = await hashAutoV3('prepared-public', preflight);
  const attemptKey = await hashAutoV3('automatic-attempt', { scope: SCOPE, source_target_commit: f.release.source_commit,
    profile_sha256: PROFILE.profile_sha256, config_contract_sha256: H2, data_contract_sha256: H3 });
  return { schema_version: 'mcs.start-request.v3', request_id: uuid(), request_nonce: H2,
    operation_id: uuid(), scope: SCOPE, consent_id: f.consentId, local_consent_epoch: 1, policy_epoch: 1,
    rollout_epoch: 1, publication_id: PUB_ID, manifest_digest: manifestDigest, compatibility_sha256: compatSha,
    preflight, preflight_sha256: preflightSha, attempt_key: attemptKey,
    window: { starts_at: NOW - 60000, ends_at: NOW + 3600000 }, rollout: rolloutBinding };
}

const statusReq = (op, kind, objectId, over = {}) => ({ schema_version: 'mcs.status-request.v3',
  request_id: uuid(), request_nonce: H2, scope: SCOPE, operation_id: op, kind, object_id: objectId, ...over });
const outcomeReq = (opId, grant, over = {}) => ({ schema_version: 'mcs.outcome.v3', report_id: uuid(), request_nonce: H2, report_sequence: 1,
  scope: SCOPE, operation_id: opId, grant_id: grant.grant_id, attempt_key: grant.attempt_key,
  target: grant.target, installed: grant.target, verified_installed: grant.target,
  state: 'verified', readiness: 'ready', runtime_generation: grant.runtime_generation,
  started_at: NOW - 2000, observed_at: NOW - 1000, verified_at: NOW - 1500,
  local_proof_id: uuid(), error_code: 'NONE', rollout: grant.rollout, ...over });
const healthObs = (opId, grant, seq, over = {}) => ({ schema_version: 'mcs.health-observation.v3', report_id: uuid(), request_nonce: H2,
  health_sequence: seq, scope: SCOPE, rollout: grant.rollout, operation_id: opId,
  grant_id: grant.grant_id, target: grant.target, runtime_generation: grant.runtime_generation,
  boot_id: grant.boot_id, local_runtime_proof_id: uuid(), status: 'healthy', reason_code: 'NONE',
  observed_at: NOW - 500, ...over });

test('I2: broker経由でselect→metadata→start→status→result→healthの署名往復が完結する', async t => {
  const f = await fullFixture(t);
  const verify = (env, purpose, definition) => verifyAutoEnvelope(env, { purpose, pins: f.sign.pins, now: NOW, expected: { schema_version: definition } });

  // select: 署名Offer(candidate)
  const selBody = selectReq(f);
  const sel = await f.hit('/v3/mcs/releases/select', selBody);
  assert.equal(sel.status, 200);
  const offer = await verify(sel.data, 'mcs-auto-offer-v3', 'mcs.offer.v3');
  assert.equal(offer.status, 'candidate'); assert.equal(offer.reason, 'ELIGIBLE');
  assert.equal(offer.selected.publication_id, PUB_ID);
  assert.equal(offer.selected.release.release_id, f.releaseId);

  // select replay: 同一request_id+同一bytes→同一envelope
  const sel2 = await f.hit('/v3/mcs/releases/select', selBody);
  assert.equal(sel2.status, 200);
  assert.equal(canonical(sel2.data), canonical(sel.data));

  // metadata: attestation/compatibility kind
  const metaA = await f.hit('/v3/mcs/releases/metadata', metaReq(f.releaseId, 'attestation'));
  assert.equal(metaA.status, 200);
  const metaC = await f.hit('/v3/mcs/releases/metadata', metaReq(f.releaseId, 'compatibility'));
  assert.equal(metaC.status, 200);
  const compatEnv = metaC.data;
  assert.equal(compatEnv.purpose, 'mcs-auto-compatibility-v3');
  const compatPayload = await verifyAutoEnvelope(compatEnv, { purpose: 'mcs-auto-compatibility-v3', pins: f.sign.pins, now: NOW, expected: { schema_version: 'mcs.compatibility.v3' } });
  assert.equal(compatPayload.target.release_id, f.releaseId);

  // start: 署名StartGrant
  const startBody = await startReqFor(f);
  const started = await f.hit('/v3/mcs/releases/start', startBody);
  assert.equal(started.status, 200);
  const grant = await verify(started.data, 'mcs-auto-grant-v3', 'mcs.start-grant.v3');
  assert.equal(grant.operation_id, startBody.operation_id);
  assert.equal(grant.target.release_id, f.releaseId);
  assert.equal(f.db.sqlite.prepare('SELECT phase FROM mcs_auto_operations WHERE operation_id=?').get(startBody.operation_id).phase, 'grant_issued');

  // status: 署名OperationStatus
  const st = await f.hit('/v3/mcs/releases/status', statusReq(startBody.operation_id, 'start', grant.grant_id));
  assert.equal(st.status, 200);
  const status = await verify(st.data, 'mcs-auto-status-v3', 'mcs.operation-status.v3');
  assert.equal(status.state, 'granted');

  // result: 署名OutcomeAck → phase=verified・slot解放
  const outcome = outcomeReq(startBody.operation_id, grant);
  const res = await f.hit('/v3/mcs/releases/result', outcome);
  assert.equal(res.status, 200);
  const ack = await verify(res.data, 'mcs-auto-ack-v3', 'mcs.outcome-ack.v3');
  assert.equal(ack.state, 'received');
  assert.equal(f.db.sqlite.prepare('SELECT phase,slot_held FROM mcs_auto_operations WHERE operation_id=?').get(startBody.operation_id).phase, 'verified');

  // health: 署名HealthAck → healthy_since確立
  const obs = healthObs(startBody.operation_id, grant, 1);
  const hl = await f.hit('/v3/mcs/releases/health', obs);
  assert.equal(hl.status, 200);
  const hack = await verify(hl.data, 'mcs-auto-health-ack-v3', 'mcs.health-ack.v3');
  assert.equal(hack.report_id, obs.report_id);
  assert.equal(f.db.sqlite.prepare('SELECT healthy_since FROM mcs_auto_health_heads WHERE operation_id=?').get(startBody.operation_id).healthy_since, NOW);
});

test('I2: flag OFFで新規startは404だが発行済operationのreceiptは継続受領する', async t => {
  const f = await fullFixture(t);
  const startBody = await startReqFor(f);
  const started = await f.hit('/v3/mcs/releases/start', startBody);
  assert.equal(started.status, 200);
  const grant = await verifyAutoEnvelope(started.data, { purpose: 'mcs-auto-grant-v3', pins: f.sign.pins, now: NOW, expected: { schema_version: 'mcs.start-grant.v3' } });
  const off = { ...f.env, MCS_AUTO_ENABLED: 'false' };
  // 新規start/select/metadataは404
  for (const [path, body] of [
    ['/v3/mcs/releases/select', selectReq(f)],
    ['/v3/mcs/releases/metadata', metaReq(f.releaseId, 'attestation')],
    ['/v3/mcs/releases/start', await startReqFor(f)],
  ]) {
    const r = await f.hit(path, body, off);
    assert.equal(r.status, 404, path);
  }
  // 発行済operationのstatus/result/healthは限定認証で受領継続
  const st = await f.hit('/v3/mcs/releases/status', statusReq(startBody.operation_id, 'start', grant.grant_id), off);
  assert.equal(st.status, 200);
  const res = await f.hit('/v3/mcs/releases/result', outcomeReq(startBody.operation_id, grant), off);
  assert.equal(res.status, 200);
  const hl = await f.hit('/v3/mcs/releases/health', healthObs(startBody.operation_id, grant, 1), off);
  assert.equal(hl.status, 200);
});

test('AT111: credential正規rotation後の同一結果bytes再送はdedupe receiptを返し失効keyを拒否する', async t => {
  const f = await fullFixture(t);
  const verify = (env, purpose, definition) => verifyAutoEnvelope(env, { purpose, pins: f.sign.pins, now: NOW, expected: { schema_version: definition } });
  const sel = await f.hit('/v3/mcs/releases/select', selectReq(f));
  assert.equal(sel.status, 200);
  const startBody = await startReqFor(f);
  const started = await f.hit('/v3/mcs/releases/start', startBody);
  assert.equal(started.status, 200);
  const grant = await verify(started.data, 'mcs-auto-grant-v3', 'mcs.start-grant.v3');
  const outcome = outcomeReq(startBody.operation_id, grant);
  const res1 = await f.hit('/v3/mcs/releases/result', outcome);
  assert.equal(res1.status, 200);
  const ack1 = await verify(res1.data, 'mcs-auto-ack-v3', 'mcs.outcome-ack.v3');
  const outcomesBefore = f.db.sqlite.prepare('SELECT COUNT(*) AS c FROM mcs_auto_outcomes').get().c;

  // 正規rotation: 旧key_idをretiring(grace)へ落とし、新key_id(generation=2)をactiveで発行する。
  // retiringはscope解決を通過するため、auto経路の認証時active検査が無いと
  // 旧keyがreplay/read経路を通過し得た(本修正で401化)。
  const KEY_ID2 = uuid(), KEY2 = 'f'.repeat(64);
  f.db.sqlite.prepare("UPDATE device_credentials SET status='retiring',expires_at=? WHERE tenant_id=? AND device_id=? AND key_id=?")
    .run(NOW + 86400000, TENANT, DEVICE, KEY_ID);
  const ciphertext2 = await encryptKey(f.env, { tenant: TENANT, environment: ENV_NAME }, DEVICE, KEY_ID2, KEY2);
  f.db.sqlite.prepare(`INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch)
    VALUES(?,?,?,2,'active',?,?,?,?,?)`)
    .run(TENANT, DEVICE, KEY_ID2, ciphertext2, 'synthetic-1', await digest(bytes(KEY2)), NOW, REALM);

  // 現行credentialで同一Outcome bytesを再送 → durable dedupeが同一receiptを再構成する
  const rotated = { device_id: DEVICE, key_id: KEY_ID2 };
  const res2 = await f.broker.fetch(await fleetRequest('/v3/mcs/releases/result', outcome, rotated, { now: NOW, host: 'support.invalid', key: KEY2 }), f.env);
  assert.equal(res2.status, 200);
  const raw2 = await res2.json();
  const ack2 = await verify(raw2, 'mcs-auto-ack-v3', 'mcs.outcome-ack.v3');
  assert.equal(ack2.report_id, outcome.report_id);
  assert.equal(ack2.state, 'received');
  // PS256署名はrandomizedだが、dedupe再構成のpayload(received_at/outcome_sha256等)は完全一致する
  assert.deepEqual(ack2, ack1);
  assert.equal(f.db.sqlite.prepare('SELECT COUNT(*) AS c FROM mcs_auto_outcomes').get().c, outcomesBefore);
  assert.equal(f.db.sqlite.prepare('SELECT phase FROM mcs_auto_operations WHERE operation_id=?').get(startBody.operation_id).phase, 'verified');

  // retiringへ落ちた旧keyはreceipt再取得も拒否される(新keyへの切替後はauto経路を使えない)
  const oldRes = await f.broker.fetch(await fleetRequest('/v3/mcs/releases/result', outcome, IDENT, { now: NOW, host: 'support.invalid' }), f.env);
  assert.equal(oldRes.status, 401);
  const oldStatus = await f.broker.fetch(await fleetRequest('/v3/mcs/releases/status', statusReq(startBody.operation_id, 'verified', outcome.report_id), IDENT, { now: NOW, host: 'support.invalid' }), f.env);
  assert.equal(oldStatus.status, 401);

  // AT125: rotation後の再pollは現行credentialで受理され、保存済みassignment snapshotは不変
  const assignsBefore = f.db.sqlite.prepare('SELECT assignment_id,assigned_stage,wave_index,allocation_epoch,status,target_release_id FROM mcs_rollout_assignments ORDER BY assignment_id').all();
  const sel3 = await f.broker.fetch(await fleetRequest('/v3/mcs/releases/select', selectReq(f), rotated, { now: NOW, host: 'support.invalid', key: KEY2 }), f.env);
  assert.equal(sel3.status, 200);
  assert.deepEqual(f.db.sqlite.prepare('SELECT assignment_id,assigned_stage,wave_index,allocation_epoch,status,target_release_id FROM mcs_rollout_assignments ORDER BY assignment_id').all(), assignsBefore);
});

test('I2: 未登録device・改竄署名・別hostは境界で拒否する', async t => {
  const f = await fullFixture(t);
  // 未知device→scope解決で403、改竄署名→401、別host→403 ORIGIN_DENIED
  const badIdent = { device_id: crypto.randomUUID(), key_id: crypto.randomUUID() };
  const res = await f.broker.fetch(await fleetRequest('/v3/mcs/releases/select', selectReq(f), badIdent, { now: NOW, host: 'support.invalid' }), f.env);
  assert.equal(res.status, 403);
  // 署名不正: 別鍵で署名したrequestは401
  const forged = await fleetRequest('/v3/mcs/releases/select', selectReq(f), IDENT, { now: NOW, host: 'support.invalid', key: '9'.repeat(64) });
  const res2 = await f.broker.fetch(forged, f.env);
  assert.equal(res2.status, 401);
  // 別host→403 ORIGIN_DENIED
  const other = await f.broker.fetch(await fleetRequest('/v3/mcs/releases/select', selectReq(f), IDENT, { now: NOW, host: 'evil.invalid' }), f.env);
  assert.equal(other.status, 403);
});

// AT040: device credentialの正しい署名であっても、request内scopeが
// 認証device/enrollment由来のscopeと一致しなければ拒否する。
// tenant/device/installation/realm/environmentは403、stream/profileは
// candidateを出さない署名none-offerでfail-closedになることを確認する。
test('AT040: 正署名でもscope各項目の不一致は拒否する', async t => {
  const f = await fullFixture(t);
  const offerStatus = async res => {
    assert.equal(res.status, 200);
    const env = await verifyAutoEnvelope(res.data, { purpose: 'mcs-auto-offer-v3', pins: f.sign.pins, now: NOW, expected: { schema_version: 'mcs.offer.v3' } });
    return env.status;
  };
  // scopeMatches/realmBound対象(tenant/device/installation/realm/environment)は403
  for (const [name, scope] of [
    ['tenant', { ...SCOPE, tenant: 'other-tenant' }],
    ['device', { ...SCOPE, device_id: crypto.randomUUID() }],
    ['installation', { ...SCOPE, installation: 'other-inst' }],
    ['realm', { ...SCOPE, realm_epoch: 'other-realm' }],
    ['environment', { ...SCOPE, environment: 'prod' }],
  ]) {
    const res = await f.hit('/v3/mcs/releases/select', selectReq(f, { scope }));
    assert.equal(res.status, 403, name);
  }
  // stream_idはenrollment照合項目: 不一致はcandidateを出さず署名none-offer(POLICY_HOLD)でfail-closed
  const streamRes = await f.hit('/v3/mcs/releases/select', selectReq(f, { scope: { ...SCOPE, stream_id: 'other-stream' } }));
  assert.equal(await offerStatus(streamRes), 'none');
  // profile不一致もassignment照合でcandidateを出さない(none-offer)
  const profileRes = await f.hit('/v3/mcs/releases/select', selectReq(f, { profile: { ...PROFILE, profile_sha256: '9'.repeat(64) } }));
  assert.equal(await offerStatus(profileRes), 'none');
  // assertion「STARTなし」: start経路でもscope/profile不一致はgrant発行前に拒否される
  const opsBefore = f.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_operations').get().c;
  for (const [name, scope] of [
    ['tenant', { ...SCOPE, tenant: 'other-tenant' }],
    ['device', { ...SCOPE, device_id: crypto.randomUUID() }],
    ['installation', { ...SCOPE, installation: 'other-inst' }],
    ['realm', { ...SCOPE, realm_epoch: 'other-realm' }],
    ['environment', { ...SCOPE, environment: 'prod' }],
  ]) {
    const sb = await startReqFor(f);
    sb.scope = scope;
    const res = await f.hit('/v3/mcs/releases/start', sb);
    assert.equal(res.status, 403, 'start/' + name);
  }
  // stream不一致はenrollment照合で404、profile不一致は409 PROFILE_MISMATCH — いずれもgrant前
  const sbStream = await startReqFor(f);
  sbStream.scope = { ...SCOPE, stream_id: 'other-stream' };
  assert.equal((await f.hit('/v3/mcs/releases/start', sbStream)).status, 404);
  const sbProfile = await startReqFor(f);
  sbProfile.preflight = { ...sbProfile.preflight, profile_sha256: '9'.repeat(64) };
  assert.equal((await f.hit('/v3/mcs/releases/start', sbProfile)).status, 409);
  assert.equal(f.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_operations').get().c, opsBefore);
});

// 03_CONTRACTS: device routeのerror応答は mcs.release-error.v3 closed object。
// 内部codeをdeviceへ出さず固定enumへ写像し、admin面は従来shapeを維持する。
test('device routeのerror応答はApiError closed objectで内部codeを出さない', async t => {
  const f = await fullFixture(t);
  const isApiError = d => d && d.schema_version === 'mcs.release-error.v3'
    && typeof d.code === 'string' && typeof d.retry_after_ms === 'number'
    && Object.keys(d).sort().join(',') === 'code,retry_after_ms,schema_version';
  // flag OFFのroute非公開(404)もdevice routeならApiError形状
  const off = { ...f.env, MCS_AUTO_ENABLED: 'false' };
  const r404 = await f.hit('/v3/mcs/releases/select', selectReq(f), off);
  assert.equal(r404.status, 404);
  assert.ok(isApiError(r404.data), JSON.stringify(r404.data));
  assert.equal(r404.data.code, 'CONTRACT_INVALID');
  // scope不一致(403)はSCOPE_MISMATCHへ写像
  const r403 = await f.hit('/v3/mcs/releases/select', selectReq(f, { scope: { ...SCOPE, tenant: 'other-tenant' } }));
  assert.equal(r403.status, 403);
  assert.ok(isApiError(r403.data));
  assert.equal(r403.data.code, 'SCOPE_MISMATCH');
  // 未登録device(403, scope解決拒否)はSCOPE_MISMATCHへ写像
  const badIdent = { device_id: crypto.randomUUID(), key_id: KEY_ID };
  const resBad = await f.broker.fetch(await fleetRequest('/v3/mcs/releases/select', selectReq(f), badIdent, { now: NOW, host: 'support.invalid' }), f.env);
  assert.equal(resBad.status, 403);
  const badData = await resBad.json();
  assert.ok(isApiError(badData));
  assert.equal(badData.code, 'SCOPE_MISMATCH');
  // contract違反body(422)はCONTRACT_INVALIDのまま
  const r422 = await f.hit('/v3/mcs/releases/select', { bogus: true });
  assert.equal(r422.status, 422);
  assert.ok(isApiError(r422.data));
  assert.equal(r422.data.code, 'CONTRACT_INVALID');
});
