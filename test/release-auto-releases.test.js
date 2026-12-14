import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fleetDatabase, NOW, KEY, fleetEnv } from './support.js';
import { digest } from '../src/security.js';
import { encryptKey, bytes } from '../fleet/crypto.js';
import { canonical } from '../fleet/support/contracts.js';
import { AutoRepository } from '../fleet/releases/auto/repository.js';
import { selectRelease, metadataRelease, startRelease, statusRelease, cancelPrestart, resultRelease, healthRelease, reconcileOrphanedStarts } from '../fleet/releases/auto/releases.js';
import { autoAdminMutation } from '../fleet/releases/auto/broker.js';
import { hashAutoV3, canonicalAuto, validateAutoValue } from '../fleet/releases/auto/contracts.js';
import { hashReleaseCore, hashReleaseManifest } from '../fleet/releases/contracts.js';
import { signAutoPayload, verifyAutoEnvelope } from '../fleet/releases/auto/signatures.js';

const sql = n => readFileSync(new URL('../fleet/migrations/' + n, import.meta.url), 'utf8');
const H = 'a'.repeat(64), H2 = 'b'.repeat(64), H3 = 'c'.repeat(64);
const TENANT = 'self', INSTALL = 'self', ENV_NAME = 'synthetic', STREAM = 'st', TD = 'td', REALM = 'realm-1';
const DEVICE = crypto.randomUUID(), KEY_ID = crypto.randomUUID();
const PUB_ID = crypto.randomUUID(), ROLLOUT_ID = crypto.randomUUID(), ASSIGNMENT_ID = crypto.randomUUID();
const POLICY_ID = crypto.randomUUID(), COHORT_ID = crypto.randomUUID();
const COMMIT = 'd'.repeat(40), PROOF = 'e'.repeat(64);
const uuid = () => crypto.randomUUID();
const b64u = b => btoa(String.fromCharCode(...b)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const S = { tenant: TENANT, installation: INSTALL, environment: ENV_NAME };
const SCOPE = { product: 'hermes-mcs', tenant: TENANT, installation: INSTALL, device_id: DEVICE, realm_epoch: REALM, environment: ENV_NAME, stream_id: STREAM };
const PRODUCT_SCOPE = { product: 'hermes-mcs', environment: ENV_NAME, trust_domain: TD, stream_id: STREAM };
const PROFILE = { profile_id: 'auto-mini', profile_sha256: H, runtime_mode: 'standalone', os: 'macos', cpu: 'arm64', python: [3, 14], control_closure_sha256: 'f'.repeat(64) };
const CORE = { schema_version: 'sdc.release.core.v1', code_seq: 2, commit: COMMIT,
  artifact: { sha256: '1'.repeat(64), size: 4096 }, lock: { sha256: H2 }, schema: { target: 1 } };
const ATTESTATION = { schema_version: 'sdc.release.attestation.v1', release_id: '0'.repeat(64), core: {}, issued_at: NOW - 1000 };
const refFor = seq => ({ release_id: '9'.repeat(64), code_seq: seq, source_commit: '8'.repeat(40), artifact_sha256: '7'.repeat(64), artifact_size: 100 });

async function signing() {
  const pair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const kid = await digest(spki);
  return { kid, privateJwk: await crypto.subtle.exportKey('jwk', pair.privateKey),
    pins: [{ kid, purposes: ['mcs-auto-offer-v3', 'mcs-auto-compatibility-v3', 'mcs-auto-grant-v3', 'mcs-auto-ack-v3', 'mcs-auto-status-v3', 'mcs-auto-health-ack-v3'], spki: b64u(spki), not_before: 0, expires_at: 4102444800000 }] };
}

let CIPHERTEXT;
function auth(nonce) {
  return { device: DEVICE, key: KEY_ID, epoch: 1, credential: { ciphertext: CIPHERTEXT, realm_epoch: REALM },
    signedAt: NOW, nonce, requestHash: H2, allowed: "d.state='active' AND c.status='active'" };
}

function setup(t) {
  const db = fleetDatabase(); t.after(() => db.close());
  for (const m of ['0018_releases.sql', '0019_release_apply.sql',
    '0020_mcs_auto_foundation.sql', '0021_mcs_auto_rollout.sql', '0022_mcs_auto_enrollment_profile.sql',
    '0023_mcs_auto_policy_admin.sql', '0024_mcs_auto_rollout_permission.sql', '0025_mcs_auto_publication_request.sql',
    '0026_mcs_auto_rollout_create.sql', '0027_mcs_auto_publication_finalize.sql', '0028_mcs_auto_select_requests.sql',
    '0029_mcs_auto_rollout_actions.sql','0036_mcs_auto_rollout_scope.sql']) db.sqlite.exec(sql(m));

  const env = fleetEnv(db), repo = new AutoRepository(db, () => NOW, { tenant: TENANT });
  db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,?,'synthetic','Synthetic','active',?)")
    .run(TENANT, DEVICE, INSTALL, NOW);
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(REALM);
  return { db, env, repo };
}

async function seedCredential(x) {
  const ciphertext = await encryptKey(x.env, { tenant: TENANT, environment: ENV_NAME }, DEVICE, KEY_ID, KEY);
  x.db.sqlite.prepare(`INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch)
    VALUES(?,?,?,1,'active',?,?,?,?,?)`).run(TENANT, DEVICE, KEY_ID, ciphertext, x.env.KEK_ID, await digest(bytes(KEY)), NOW, REALM);
  CIPHERTEXT = ciphertext;
}

async function seedPolicy(x) {
  const policy = { schema_version: 'mcs.rollout-policy.v3', policy_id: POLICY_ID, policy_revision: 1,
    product_scope: PRODUCT_SCOPE, promotion_mode: 'manual', start_self_on_registration: false,
    stages: ['self', 'pilot', 'pct10', 'pct50', 'general'].map((stage, i) => ({ stage, cumulative_basis_points: [0, 0, 1000, 5000, 10000][i], soak_ms: 3600000, min_new_verified: 0, requires_manual_advance: i < 4 })),
    max_parallel_devices: 2, max_parallel_per_tenant: 1, health_interval_ms: 60000, max_health_gap_ms: 120000,
    max_health_observation_age_ms: 30000, assignment_wait_ms: 3600000, max_tenants: 10, max_devices: 100, max_profiles: 2,
    rank_key_id: 'rank-key-1', issued_at: NOW - 1000, expires_at: NOW + 86400000,
    max_wave_tenants: 2, wave_soak_ms: 3600000, tenant_canary_soak_ms: 3600000 };
  const sha = await hashAutoV3('rollout-policy', policy);
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_policy_versions(policy_id,policy_revision,policy_raw,policy_sha256,approved_actor_ref,approval_receipt_sha256,valid_from,valid_until,active)
    VALUES(?,1,?,?,?,?,?,NULL,1)`).run(policy.policy_id, canonicalAuto(policy, { definition: 'RolloutPolicy' }), sha, H3, H3, NOW - 1);
  return { policy, sha };
}

async function seedConsent(x, { enabled = true, consentId = uuid() } = {}) {
  const consent = validateAutoValue({
    schema_version: 'mcs.standing-consent.v3', consent_id: consentId, scope: SCOPE, profile: PROFILE,
    allowed_class: 'code-only-compatible', timezone: 'Asia/Tokyo',
    windows: [{ weekday: 0, start_minute: 120, end_minute: 240 }],
    max_prepare_seconds: 60, max_prepare_count_24h: 2, max_prepare_seconds_24h: 120,
    local_consent_epoch: 1, policy_epoch: 1, central_policy_id: POLICY_ID, central_policy_sha256: H3,
    confirmation_receipt_id: uuid(), confirmed_at: NOW - 1000, expires_at: NOW + 86400000,
    enabled, early_adopter: false, rollout_policy_sha256: H3,
  }, { definition: 'StandingConsent' });
  const consentSha = await hashAutoV3('standing-consent', consent);
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_enrollments(tenant_id,installation_id,device_id,realm_epoch,product,trust_domain,environment,stream_id,
    consent_id,consent_sha256,consent_raw,profile_sha256,profile_raw,local_consent_epoch,central_policy_epoch,state,qualification_id,qualification_sha256,pilot_opt_in,enrollment_revision,expires_at,updated_at)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,1,1,'active',?,?,0,1,NULL,?)`)
    .run(TENANT, INSTALL, DEVICE, REALM, 'hermes-mcs', TD, ENV_NAME, STREAM,
      consentId, consentSha, canonicalAuto(consent, { definition: 'StandingConsent' }),
      PROFILE.profile_sha256, canonicalAuto(PROFILE, { definition: 'Profile' }), uuid(), H3, NOW);
  return { consent, consentSha, consentId };
}

async function seedPublication(x, releaseId, core = CORE) {
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_publications(publication_id,product,trust_domain,environment,stream_id,repo_id,tag,tag_oid,source_commit,
    request_id,request_hash,publisher_policy_sha256,publisher_identity,acceptance_sha256,phase,revision,fencing_token,code_seq,
    core_digest,target_digest,asset_set_sha256,github_release_id,lease_expires_at,created_at,updated_at)
    VALUES(?,'hermes-mcs',?,?,?,1,'v2.0.0',?,?,?,?,?,'pub',?,'registered',1,1,2,?,?,?,NULL,?,?,?)`)
    .run(PUB_ID, TD, ENV_NAME, STREAM, 'b'.repeat(40), COMMIT, uuid(), H3, H3, H3, releaseId, H3, H3, NOW + 60000, NOW, NOW);
  const release = { release_id: releaseId, code_seq: 2, source_commit: COMMIT, artifact_sha256: core.artifact.sha256, artifact_size: core.artifact.size };
  const record = validateAutoValue({
    schema_version: 'mcs.publication-record.v3', publication_id: PUB_ID,
    source: { repository_id: 1, repository_owner_id: 1, tag: 'v2.0.0', tag_oid: COMMIT, commit: COMMIT, main_snapshot_sha: COMMIT },
    release, github_release_id: 1,
    assets: [1, 2, 3, 4, 5].map(i => ({ asset_id: i, name: `asset-${i}.bin`, size: 10 + i, sha256: i.toString(16).padStart(64, '0') })),
    github_release_proof_sha256: PROOF, acceptance_sha256: H3, asset_set_sha256: H3,
    immutable: true, registered_at: NOW - 1000, last_github_observed_at: NOW - 1000, suspended: false,
  }, { definition: 'PublicationRecord' });
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_publication_records(publication_id,repo_id,github_release_id,record_raw,record_sha256,registered_at,suspend_epoch)
    VALUES(?,1,1,?,?,?,0)`).run(PUB_ID, canonicalAuto(record, { definition: 'PublicationRecord' }), await digest(canonical(record)), NOW);
  return { release, record };
}

async function seedAssets(x, sign, { attestation = ATTESTATION, compatPayloads = null, core = CORE } = {}) {
  const releaseId = x.db.sqlite.prepare('SELECT core_digest FROM mcs_auto_publications WHERE publication_id=?').get(PUB_ID).core_digest;
  const release = { release_id: releaseId, code_seq: 2, source_commit: COMMIT, artifact_sha256: core.artifact.sha256, artifact_size: core.artifact.size };
  const payloads = compatPayloads ?? [{
    schema_version: 'mcs.compatibility.v3', scope: PRODUCT_SCOPE, target: release, profile: PROFILE,
    bases: [{ base_release_id: '6'.repeat(64), base_commit: '5'.repeat(40), base_schema: 1, base_profile_sha256: PROFILE.profile_sha256,
      config_contract_sha256: H2, data_contract_sha256: H3, control_closure_sha256: PROFILE.control_closure_sha256 }],
    target_schema: 1, allowed_class: 'code-only-compatible',
    config_contract_sha256: H2, data_contract_sha256: H3, classification_evidence_sha256: H2,
    db_migration: false, runtime_change: false, configuration_change: false, authorization_expansion: false, issued_at: NOW - 1000,
  }];
  const envelopes = [];
  for (const p of payloads) envelopes.push(await signAutoPayload(p, { purpose: 'mcs-auto-compatibility-v3', ...sign, now: NOW }));
  const rows = [
    ['release-core.json', canonical(core)],
    ['release-attestation.initial.json', canonical(attestation)],
    ['compatibility.json', canonical(envelopes)],
  ];
  for (const [name, text] of rows) {
    const bytes = new TextEncoder().encode(text);
    x.db.sqlite.prepare('INSERT INTO mcs_auto_publication_assets(publication_id,asset_name,object_sha256,size,bytes) VALUES(?,?,?,?,?)')
      .run(PUB_ID, name, await digest(bytes), bytes.length, text);
  }
  return envelopes;
}

async function seedRollout(x, { policySha, releaseId, stage = 'self', status = 'active', sealed = 1, epoch = 1 } = {}) {
  x.db.sqlite.prepare(`INSERT INTO mcs_rollouts(rollout_id,product,trust_domain,environment,stream_id,publication_id,target_release_id,
    rollout_policy_id,rollout_policy_revision,rollout_policy_sha256,cohort_id,cohort_sha256,cohort_sealed,cohort_size,current_stage,status,
    revision,authorization_epoch,allocation_epoch,health_revision,freeze_at,pause_reason,requires_manual_advance,created_at,updated_at)
    VALUES(?,'hermes-mcs',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(ROLLOUT_ID, TD, ENV_NAME, STREAM, PUB_ID, releaseId, POLICY_ID, 1, policySha, COHORT_ID, sealed ? H3 : null, sealed, 1,
      stage, status, 1, epoch, 1, 1, NOW, null, 0, NOW, NOW);
}

function seedWave(x, { stage = 'self', wave = 1, state = 'active' } = {}) {
  x.db.sqlite.prepare('INSERT INTO mcs_rollout_waves(rollout_id,stage,wave_index,member_set_sha256,state,revision,soak_until) VALUES(?,?,?,?,?,1,NULL)')
    .run(ROLLOUT_ID, stage, wave, H3, state);
}

function seedAssignment(x, { policySha, releaseId, stage = 'self', wave = 1, status = 'assigned', startBy = null } = {}) {
  x.db.sqlite.prepare(`INSERT INTO mcs_rollout_assignments(assignment_id,rollout_id,tenant_id,installation_id,device_id,
    product,trust_domain,environment,stream_id,target_release_id,profile_sha256,assigned_stage,wave_index,cohort_sha256,
    rollout_policy_sha256,allocation_epoch,assigned_at,start_by,status,current_operation_id)
    VALUES(?,?,?,?,?,'hermes-mcs',?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(ASSIGNMENT_ID, ROLLOUT_ID, TENANT, INSTALL, DEVICE, TD, ENV_NAME, STREAM, releaseId, PROFILE.profile_sha256,
      stage, wave, H3, policySha, 1, NOW, startBy, status, null);
}

function selectReq({ consentId, scope = SCOPE, profile = PROFILE, currentSeq = 1, verifiedSeq = 1, requestId = uuid() } = {}) {
  return { schema_version: 'mcs.selection-request.v3', request_id: requestId, request_nonce: H2, scope, profile,
    current_release: refFor(currentSeq), verified_release: refFor(verifiedSeq),
    consent_id: consentId, local_consent_epoch: 1, policy_epoch: 1, runtime_generation: 1 };
}

// AT015: 未完publication(registered未到達)はdurable registryのphaseで
// 識別され、select/rolloutの対象にしない — queue相当の未完requestを
// 完了台帳として扱わない。phase='reserved'/'packaged'ではcandidateを
// 発行せずfail-closedになることを確認。
test('AT015: 未完phaseのpublicationはselect対象にならない', async t => {
  const { x, sign, consentId } = await fullFixture(t);
  for (const phase of ['reserved', 'packaged']) {
    x.db.sqlite.prepare('UPDATE mcs_auto_publications SET phase=?').run(phase);
    const env = await selectRelease(selectReq({ consentId, requestId: uuid() }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
    const offer = await offerOf(env, sign);
    assert.equal(offer.status, 'none', `phase=${phase}`);
    assert.equal(offer.reason, 'POLICY_HOLD');
  }
  // registeredへ戻ればcandidateへ復帰(phaseが正本でqueueではない)
  x.db.sqlite.prepare(`UPDATE mcs_auto_publications SET phase='registered'`).run();
  const env = await selectRelease(selectReq({ consentId, requestId: uuid() }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  assert.equal((await offerOf(env, sign)).status, 'candidate');
});

// AT104: 旧4 family(release_apply/support_config/support_restart/support_operations)
// のadmissionは全て共通helper autoUnresolvedSlotをslot guardへ含める
// (apply.js:237, configurations.js:109, restarts.js:161, operations.js:57)。
// auto側の未解決operationがdevice slotを占有する間、旧family側guardが
// 空を返す=admission不可、解決後は通ることをhelper単位で確認する。
test('AT104: 旧family共通のautoUnresolvedSlotがauto未解決を拒否する', async t => {
  const f = await startFixture(t);
  const { autoUnresolvedSlot } = await import('../fleet/support/operations.js');
  const DEVICE = 'dev-x';
  const slotOk = async () => {
    const g = await autoUnresolvedSlot(f.x.repo, S, DEVICE);
    return Boolean(f.x.db.sqlite.prepare(`SELECT 1 WHERE ${g.sql}`).get(...g.args));
  };
  assert.equal(await slotOk(), true); // auto op無し→旧family admission可
  const OP = uuid();
  f.x.db.sqlite.prepare(`INSERT INTO mcs_auto_operations(tenant_id,device_id,operation_id,product,trust_domain,
    environment,stream_id,installation_id,realm_epoch,target_release_id,request_hash,phase,slot_held,
    execution_revision,revision,created_at,updated_at)
    VALUES(?,?,'${OP}','hermes-mcs','td','synthetic','st','inst','realm-1',?,?,?,1,1,1,?,?)`)
    .run(TENANT, DEVICE, H, H, 'grant_issued', NOW, NOW);
  assert.equal(await slotOk(), false); // grant_issued未解決→旧family admission不可
  f.x.db.sqlite.prepare(`UPDATE mcs_auto_operations SET phase='verified',slot_held=0 WHERE operation_id=?`).run(OP);
  assert.equal(await slotOk(), true); // verified解放→再びadmission可
});

// AT103: 旧→新方向のe2e。旧family(support_operations)の未解決行が同deviceを
// 占有する間はauto startのdeviceConflictGuardがcommit guardで拒否し、
// 終端化後は同じrequestが受理される。AT104(新→旧)の対称確認。
test('AT103: 旧family未解決operationはauto startを拒否し解決後は受理', async t => {
  const f = await startFixture(t);
  const caseId = uuid();
  f.x.db.sqlite.prepare(`INSERT INTO support_cases(tenant_id,case_id,installation_id,environment,device_id,
    product,purpose_code,state,case_epoch,policy_epoch,device_epoch,realm_epoch,created_by,creator_issuer,creator_subject,
    created_at,expires_at,content_expires_at)
    VALUES(?,?,?,?,?,'hermes-mcs','HEALTH_CHECK','open',1,1,1,?,?,?,?,?,?,?)`)
    .run(TENANT, caseId, INSTALL, ENV_NAME, DEVICE, REALM, H,
      'https://synthetic.cloudflareaccess.com', 'synthetic-owner', NOW, NOW + 3600000, NOW + 1800000);
  f.x.db.sqlite.prepare(`INSERT INTO support_operations(tenant_id,operation_id,case_id,
    installation_id,environment,device_id,request_hash,requested_by,requester_issuer,requester_subject,
    intent,intent_hash,state,created_at,expires_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(TENANT, uuid(), caseId, INSTALL, ENV_NAME, DEVICE, H, H, 'issuer', 'subject', '{}', H, 'running', NOW, NOW + 3600000, NOW);
  const req = f.startReq();
  await assert.rejects(() => startRelease(req, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign }),
    e => e.status === 409 && e.code === 'STATE_CONFLICT');
  // 旧operation終端化でdevice slotが解放され、同requestが受理される
  f.x.db.sqlite.prepare(`UPDATE support_operations SET state='succeeded'`).run();
  const env = await startRelease(req, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  assert.equal((await grantOf(env, f.sign)).schema_version, 'mcs.start-grant.v3');
});

// AT146: 同device_idのenrollmentが別realm/installationへcopyされても、
// scopeのrealm_epoch/installationでenrollment検索が絞られるため誤realmの
// ownerが選択・startへ流用されない。enrollment行を別realm/installationへ
// 付け替えるとselectはcandidateを発行せずfail-closedになることを確認。
test('AT146: 別realm/installationのenrollment copyはselectでfail-closed', async t => {
  const { x, sign, consentId } = await fullFixture(t);
  const noneOffer = async () => {
    const env = await selectRelease(selectReq({ consentId, requestId: uuid() }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
    const offer = await offerOf(env, sign);
    assert.equal(offer.status, 'none');
    return offer.reason;
  };
  // enrollmentを別realmへcopyした状態: scope realm-1の検索に掛からずnone
  x.db.sqlite.prepare(`UPDATE mcs_auto_enrollments SET realm_epoch='realm-2'`).run();
  assert.equal(await noneOffer(), 'POLICY_HOLD');
  // realmを戻しinstallationだけ別値へcopy: 同様にnone
  x.db.sqlite.prepare(`UPDATE mcs_auto_enrollments SET realm_epoch=?, installation_id='inst-b'`).run(REALM);
  assert.equal(await noneOffer(), 'POLICY_HOLD');
  // 正しいscopeへ戻せばcandidateへ復帰(copyは上書きせず別行/別scopeであるべき)
  x.db.sqlite.prepare(`UPDATE mcs_auto_enrollments SET installation_id=?`).run(INSTALL);
  const env = await selectRelease(selectReq({ consentId, requestId: uuid() }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  assert.equal((await offerOf(env, sign)).status, 'candidate');
});

// self operator_owner + release.rollout.manage grant(policyPermitted系)のseed。
function seedRolloutManageGrant(x) {
  x.db.sqlite.prepare(`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,
    administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
    VALUES('self','active','synthetic-consent','versions-only',?,?, 'synthetic-admin','synthetic-window','synthetic-notify','synthetic-incident','synthetic-stop','synthetic-return','synthetic-backup',0,?,?)`)
    .run(NOW - 1, NOW + 86400000, NOW, NOW);
  x.db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,
    permission,policy_epoch,realm_epoch,not_before,expires_at,revoked_at,created_at)
    VALUES('self',?,'https://synthetic.cloudflareaccess.com','synthetic-owner','self','synthetic','installation',NULL,
    'release.rollout.manage',1,?,?,?,NULL,?)`)
    .run(crypto.randomUUID(), REALM, NOW - 1, NOW + 86400000, NOW);
}
const adminEnvFor = x => ({ ...x.env, REALM_EPOCH: REALM, MCS_AUTO_ENABLED: 'true', MCS_PUBLICATION_ENABLED: 'true',
  SUPPORT_ENABLED: 'true', RELEASE_ENABLED: 'true' });
const adminIdentity = () => ({ issuer: 'https://synthetic.cloudflareaccess.com', subject: 'synthetic-owner',
  expiresAt: NOW + 3600000, csrfExpiresAt: NOW + 3600000 });
const pubAction = (x, action, actionId) => autoAdminMutation(`/admin/v3/mcs/publications/${PUB_ID}/${action}`,
  { action_id: actionId }, adminEnvFor(x), S, x.repo, adminIdentity(), uuid(), NOW);

// AT019/SEM08: operator suspendでPublicationRecord.suspended=trueになると
// selectは既存POLICY_HOLD経路でcandidateを発行せず、resumeで復帰する。
// broker面(autoAdminMutation)のroute/flag/realm guardを通した実経路で確認する。
test('AT019: suspend中のpublicationはselectをPOLICY_HOLDで拒否しresumeで復帰', async t => {
  const { x, sign, consentId } = await fullFixture(t);
  const offer = () => selectRelease(selectReq({ consentId, requestId: uuid() }),
    { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign }).then(e => offerOf(e, sign));
  assert.equal((await offer()).status, 'candidate');
  seedRolloutManageGrant(x);
  const suspended = await pubAction(x, 'suspend', 'at019-suspend-1');
  assert.equal(suspended.status, 200);
  assert.equal(suspended.data.suspended, true); assert.equal(suspended.data.suspend_epoch, 1);
  const denied = await offer();
  assert.equal(denied.status, 'none'); assert.equal(denied.reason, 'POLICY_HOLD'); assert.equal(denied.selected, null);
  const resumed = await pubAction(x, 'resume', 'at019-resume-1');
  assert.equal(resumed.data.suspended, false); assert.equal(resumed.data.suspend_epoch, 1);
  assert.equal((await offer()).status, 'candidate');
});

// AT019/SEM08: suspended中はgrant禁止。startのfresh経路は409 POLICY_HOLDで拒否し、
// resumeで受理へ戻る。suspend中のin_progress再start(別operation_id)も同じく拒否。
// replayStart(発行済み応答の再配送)は開放のまま。
test('AT019: suspend中のstartは409 POLICY_HOLD、resumeで受理、in_progress再startも拒否', async t => {
  const f = await startFixture(t);
  const start = req => startRelease(req, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  // offer発行(select candidate)を先に確認してからsuspendする
  const offerEnv = await selectRelease(selectReq({ consentId: f.consentId, requestId: uuid() }),
    { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  assert.equal((await offerOf(offerEnv, f.sign)).status, 'candidate');
  seedRolloutManageGrant(f.x);
  await pubAction(f.x, 'suspend', 'at019-start-suspend');
  await assert.rejects(start(f.startReq()), e => e.status === 409 && e.code === 'POLICY_HOLD');
  await pubAction(f.x, 'resume', 'at019-start-resume');
  const grant = await grantOf(await start(f.startReq()), f.sign);
  assert.equal(grant.schema_version, 'mcs.start-grant.v3');
  // 1件目grant未解決(grant_issued)のまま再suspend→別operation_idの再startも拒否
  await pubAction(f.x, 'suspend', 'at019-start-suspend-2');
  await assert.rejects(start(f.startReq()), e => e.status === 409 && e.code === 'POLICY_HOLD');
});

async function offerOf(envelope, sign) {
  return verifyAutoEnvelope(envelope, { purpose: 'mcs-auto-offer-v3', pins: sign.pins, now: NOW, expected: { schema_version: 'mcs.offer.v3' } });
}

async function fullFixture(t, { consent = {}, rollout = {}, assignment = {}, assets = {}, core = CORE } = {}) {
  const x = setup(t); await seedCredential(x);
  const sign = await signing();
  const { sha: policySha } = await seedPolicy(x);
  x.policySha = policySha;
  const { consentId } = await seedConsent(x, consent);
  const releaseId = await hashReleaseCore(core);
  const { release } = await seedPublication(x, releaseId, core);
  await seedAssets(x, sign, { ...assets, core });
  await seedRollout(x, { policySha, releaseId, ...rollout });
  if (assignment !== null) seedAssignment(x, { policySha, releaseId, ...assignment });
  seedWave(x);
  return { x, sign, consentId, releaseId, release };
}

test('select: candidate Offerを発行しrequest_idでreplayする', async t => {
  const { x, sign, consentId, releaseId, release } = await fullFixture(t);
  const req = selectReq({ consentId });
  const env = await selectRelease(req, { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  const offer = await offerOf(env, sign);
  assert.equal(offer.status, 'candidate'); assert.equal(offer.reason, 'ELIGIBLE');
  assert.equal(offer.request_id, req.request_id); assert.equal(offer.request_nonce, req.request_nonce);
  assert.equal(offer.rollout_epoch, 1);
  const sel = offer.selected;
  assert.equal(sel.release.release_id, releaseId);
  assert.equal(canonical(sel.release), canonical(release));
  assert.equal(sel.manifest_digest, await hashReleaseManifest(ATTESTATION));
  assert.match(sel.compatibility_sha256, /^[0-9a-f]{64}$/);
  assert.equal(sel.publication_id, PUB_ID); assert.equal(sel.publication_proof_sha256, PROOF);
  assert.equal(sel.acceptance_sha256, H3);
  assert.equal(sel.rollout.rollout_id, ROLLOUT_ID); assert.equal(sel.rollout.assignment_id, ASSIGNMENT_ID);
  assert.equal(sel.rollout.stage, 'self'); assert.equal(sel.rollout.wave_index, 1);
  assert.equal(sel.rollout.authorization_epoch, 1); assert.equal(sel.rollout.allocation_epoch, 1);
  assert.equal(sel.rollout.policy_sha256, x.policySha); assert.equal(sel.rollout.cohort_sha256, H3);
  // 同一requestのreplayは保存済みenvelopeをそのまま返す
  const replay = await selectRelease(req, { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  assert.equal(canonical(replay), canonical(env));
  // 同request_idで異bytesは409
  await assert.rejects(() => selectRelease({ ...req, request_nonce: H3 }, { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign }),
    e => e.status === 409 && e.code === 'SELECT_CONFLICT');
});

test('select: assignment無しはCOHORT_WAITのnone Offer', async t => {
  const { x, sign, consentId } = await fullFixture(t, { assignment: null });
  const env = await selectRelease(selectReq({ consentId }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  const offer = await offerOf(env, sign);
  assert.equal(offer.status, 'none'); assert.equal(offer.reason, 'COHORT_WAIT'); assert.equal(offer.selected, null);
  assert.equal(offer.rollout_epoch, 1);
});

test('select: rollout無しはNO_NEW_RELEASE', async t => {
  const x = setup(t); await seedCredential(x); const sign = await signing();
  await seedPolicy(x); const { consentId } = await seedConsent(x);
  const env = await selectRelease(selectReq({ consentId }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  const offer = await offerOf(env, sign);
  assert.equal(offer.status, 'none'); assert.equal(offer.reason, 'NO_NEW_RELEASE'); assert.equal(offer.selected, null);
  assert.equal(offer.rollout_epoch, 1);
});

test('select: consent無効はPOLICY_HOLD', async t => {
  const { x, sign, consentId } = await fullFixture(t, { consent: { enabled: false } });
  const env = await selectRelease(selectReq({ consentId }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  const offer = await offerOf(env, sign);
  assert.equal(offer.status, 'none'); assert.equal(offer.reason, 'POLICY_HOLD'); assert.equal(offer.selected, null);
});

test('select: profile不一致はPROFILE_UNQUALIFIED', async t => {
  const { x, sign, consentId } = await fullFixture(t);
  const other = { ...PROFILE, profile_sha256: H2 };
  const env = await selectRelease(selectReq({ consentId, profile: other }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  const offer = await offerOf(env, sign);
  assert.equal(offer.status, 'none'); assert.equal(offer.reason, 'PROFILE_UNQUALIFIED');
  assert.equal(offer.profile_sha256, H2);
});

test('select: targetが既知以下ならNO_NEW_RELEASE', async t => {
  const { x, sign, consentId } = await fullFixture(t);
  const env = await selectRelease(selectReq({ consentId, currentSeq: 2, verifiedSeq: 3 }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  const offer = await offerOf(env, sign);
  assert.equal(offer.status, 'none'); assert.equal(offer.reason, 'NO_NEW_RELEASE'); assert.equal(offer.selected, null);
});

test('select: compatibilityがprofile不一致ならPROFILE_UNQUALIFIED', async t => {
  const { x, sign, consentId } = await fullFixture(t, { assets: { compatPayloads: [{
    schema_version: 'mcs.compatibility.v3', scope: PRODUCT_SCOPE,
    target: { release_id: '0'.repeat(64), code_seq: 9, source_commit: '5'.repeat(40), artifact_sha256: '4'.repeat(64), artifact_size: 1 },
    profile: { ...PROFILE, profile_sha256: H2 },
    bases: [{ base_release_id: '6'.repeat(64), base_commit: '5'.repeat(40), base_schema: 1, base_profile_sha256: H2,
      config_contract_sha256: H2, data_contract_sha256: H3, control_closure_sha256: PROFILE.control_closure_sha256 }],
    target_schema: 1, allowed_class: 'code-only-compatible',
    config_contract_sha256: H2, data_contract_sha256: H3, classification_evidence_sha256: H2,
    db_migration: false, runtime_change: false, configuration_change: false, authorization_expansion: false, issued_at: NOW - 1000,
  }] } });
  const env = await selectRelease(selectReq({ consentId }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  const offer = await offerOf(env, sign);
  assert.equal(offer.status, 'none'); assert.equal(offer.reason, 'PROFILE_UNQUALIFIED');
});

test('select: enrollment無しでも署名none Offerを返す', async t => {
  const x = setup(t); await seedCredential(x); const sign = await signing();
  await seedPolicy(x);
  const env = await selectRelease(selectReq({ consentId: uuid() }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  const offer = await offerOf(env, sign);
  assert.equal(offer.status, 'none'); assert.equal(offer.reason, 'POLICY_HOLD');
});

test('select: scope不一致は403で拒否', async t => {
  const { x, sign, consentId } = await fullFixture(t);
  const bad = { ...SCOPE, device_id: uuid() };
  await assert.rejects(() => selectRelease(selectReq({ consentId, scope: bad }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign }),
    e => e.status === 403);
  const badTenant = { ...SCOPE, tenant: 'self-b' };
  await assert.rejects(() => selectRelease(selectReq({ consentId, scope: badTenant }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign }),
    e => e.status === 403);
});

test('select: wave非activeやstage不一致はCOHORT_WAIT', async t => {
  const { x, sign, consentId } = await fullFixture(t, { rollout: { stage: 'pilot' } });
  const env = await selectRelease(selectReq({ consentId }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  const offer = await offerOf(env, sign);
  assert.equal(offer.status, 'none'); assert.equal(offer.reason, 'COHORT_WAIT');
});

function metaReq({ releaseId, kind = 'attestation', profileSha = PROFILE.profile_sha256, scope = SCOPE } = {}) {
  return { schema_version: 'mcs.metadata-request.v3', request_id: uuid(), request_nonce: H2, scope,
    release_id: releaseId, profile_sha256: profileSha, kind };
}

test('metadata: attestation kindは保存済みattestationを返す', async t => {
  const { x, sign, releaseId } = await fullFixture(t);
  const res = await metadataRelease(metaReq({ releaseId, kind: 'attestation' }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  assert.equal(res.schema_version, 'sdc.release.attestation.v1');
});

test('metadata: compatibility kindはprofile一致の署名envelopeを返す', async t => {
  const { x, sign, releaseId } = await fullFixture(t);
  const res = await metadataRelease(metaReq({ releaseId, kind: 'compatibility' }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  const payload = await verifyAutoEnvelope(res, { purpose: 'mcs-auto-compatibility-v3', pins: sign.pins, now: NOW, expected: { schema_version: 'mcs.compatibility.v3' } });
  assert.equal(payload.profile.profile_sha256, PROFILE.profile_sha256);
  assert.equal(payload.target.release_id, releaseId);
  // profile不一致は404
  await assert.rejects(() => metadataRelease(metaReq({ releaseId, kind: 'compatibility', profileSha: H2 }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign }),
    e => e.status === 404);
  // 未知releaseは404
  await assert.rejects(() => metadataRelease(metaReq({ releaseId: '0'.repeat(64), kind: 'attestation' }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign }),
    e => e.status === 404);
});

test('metadata: enrollment無し・scope不一致は拒否', async t => {
  const { x, sign, releaseId } = await fullFixture(t);
  x.db.sqlite.prepare("UPDATE mcs_auto_enrollments SET state='revoked'").run();
  await assert.rejects(() => metadataRelease(metaReq({ releaseId }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign }),
    e => e.status === 404);
  const bad = metaReq({ releaseId, scope: { ...SCOPE, device_id: uuid() } });
  await assert.rejects(() => metadataRelease(bad, { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign }),
    e => e.status === 403);
});

// ---- C6 start ----
async function startFixture(t, opts = {}) {
  const { x, sign, consentId, releaseId, release } = await fullFixture(t, opts.fixture);
  const row = x.db.sqlite.prepare("SELECT bytes FROM mcs_auto_publication_assets WHERE publication_id=? AND asset_name='compatibility.json'").get(PUB_ID);
  const compatPayload = await verifyAutoEnvelope(JSON.parse(row.bytes)[0],
    { purpose: 'mcs-auto-compatibility-v3', pins: sign.pins, now: NOW, expected: { schema_version: 'mcs.compatibility.v3' } });
  const compatSha = await hashAutoV3('compatibility', compatPayload);
  const manifestDigest = await hashReleaseManifest(ATTESTATION);
  const rolloutBinding = { rollout_id: ROLLOUT_ID, assignment_id: ASSIGNMENT_ID, policy_sha256: x.policySha,
    cohort_sha256: H3, allocation_epoch: 1, authorization_epoch: 1, stage: 'self', wave_index: 1 };
  const preflight = { schema_version: 'mcs.prepared-public.v3', local_preflight_id: uuid(), local_backup_evidence_id: uuid(),
    current_release: refFor(1), target_release: release, profile_sha256: PROFILE.profile_sha256,
    control_closure_sha256: PROFILE.control_closure_sha256, config_contract_sha256: H2, data_contract_sha256: H3,
    installed_schema: 1, prepare_nonce: H2, execution_revision: 1, runtime_generation: 1, boot_id: H3,
    resources_verified: true, observed_at: NOW - 1000, rollout: rolloutBinding };
  const preflightSha = await hashAutoV3('prepared-public', preflight);
  const attemptKey = await hashAutoV3('automatic-attempt', { scope: SCOPE, source_target_commit: release.source_commit,
    profile_sha256: PROFILE.profile_sha256, config_contract_sha256: H2, data_contract_sha256: H3 });
  const startReq = (over = {}) => ({ schema_version: 'mcs.start-request.v3', request_id: uuid(), request_nonce: H2,
    operation_id: uuid(), scope: SCOPE, consent_id: consentId, local_consent_epoch: 1, policy_epoch: 1,
    rollout_epoch: 1, publication_id: PUB_ID, manifest_digest: manifestDigest, compatibility_sha256: compatSha,
    preflight, preflight_sha256: preflightSha, attempt_key: attemptKey,
    window: { starts_at: NOW - 60000, ends_at: NOW + 3600000 }, rollout: rolloutBinding, ...over });
  return { x, sign, consentId, releaseId, release, compatSha, manifestDigest, rolloutBinding, preflight, preflightSha, attemptKey, startReq };
}

async function grantOf(envelope, sign) {
  return verifyAutoEnvelope(envelope, { purpose: 'mcs-auto-grant-v3', pins: sign.pins, now: NOW, expected: { schema_version: 'mcs.start-grant.v3' } });
}

test('start: StartGrantを発行しrequest_idでreplayする', async t => {
  const f = await startFixture(t);
  const req = f.startReq();
  const env = await startRelease(req, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  const grant = await grantOf(env, f.sign);
  assert.equal(grant.operation_id, req.operation_id);
  assert.equal(grant.start_request_id, req.request_id);
  assert.equal(grant.request_nonce, req.request_nonce);
  assert.equal(grant.publication_id, PUB_ID);
  assert.equal(grant.manifest_digest, f.manifestDigest);
  assert.equal(grant.compatibility_sha256, f.compatSha);
  assert.equal(grant.attempt_key, f.attemptKey);
  assert.equal(grant.preflight_sha256, f.preflightSha);
  assert.equal(grant.target.release_id, f.releaseId);
  assert.equal(grant.expires_at - grant.issued_at, 30000);
  assert.ok(grant.issued_at <= grant.not_before && grant.not_before < grant.expires_at);
  // DB状態: grant_issued + slot保持 + attempt reserved + assignment in_progress
  const op = f.x.db.sqlite.prepare('SELECT * FROM mcs_auto_operations WHERE operation_id=?').get(req.operation_id);
  assert.equal(op.phase, 'grant_issued'); assert.equal(op.slot_held, 1); assert.equal(op.grant_id, grant.grant_id);
  assert.equal(f.x.db.sqlite.prepare('SELECT state FROM mcs_auto_attempts WHERE operation_id=?').get(req.operation_id).state, 'reserved');
  assert.equal(f.x.db.sqlite.prepare('SELECT holder_operation_id FROM mcs_auto_tenant_slots WHERE tenant_id=?').get(TENANT).holder_operation_id, req.operation_id);
  assert.equal(f.x.db.sqlite.prepare('SELECT status FROM mcs_rollout_assignments WHERE assignment_id=?').get(ASSIGNMENT_ID).status, 'in_progress');
  // replayは保存済みenvelopeを返す
  const replay = await startRelease(req, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  assert.equal(canonical(replay), canonical(env));
  // 同request_idで異bytesは409
  await assert.rejects(() => startRelease({ ...req, request_nonce: H3 }, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign }),
    e => e.status === 409 && e.code === 'START_CONFLICT');
});

test('start: binding違反は409で拒否', async t => {
  const f = await startFixture(t);
  const a = f.x.repo, s = S, au = auth(uuid()), n = NOW, sg = f.sign;
  await assert.rejects(() => startRelease(f.startReq({ manifest_digest: H2 }), { repo: a, s, auth: au, now: n, signing: sg }), e => e.status === 409);
  await assert.rejects(() => startRelease(f.startReq({ compatibility_sha256: H2 }), { repo: a, s, auth: au, now: n, signing: sg }), e => e.status === 409);
  await assert.rejects(() => startRelease(f.startReq({ attempt_key: H2 }), { repo: a, s, auth: au, now: n, signing: sg }), e => e.status === 409 && e.code === 'ATTEMPT_MISMATCH');
  await assert.rejects(() => startRelease(f.startReq({ preflight_sha256: H2 }), { repo: a, s, auth: au, now: n, signing: sg }), e => e.status === 409 && e.code === 'PREFLIGHT_MISMATCH');
  await assert.rejects(() => startRelease(f.startReq({ window: { starts_at: NOW + 999999, ends_at: NOW + 1999999 } }), { repo: a, s, auth: au, now: n, signing: sg }), e => e.status === 409 && e.code === 'WINDOW_CLOSED');
  await assert.rejects(() => startRelease(f.startReq({ rollout_epoch: 2 }), { repo: a, s, auth: au, now: n, signing: sg }), e => e.status === 409 && e.code === 'EPOCH_MISMATCH');
  await assert.rejects(() => startRelease(f.startReq({ consent_id: uuid() }), { repo: a, s, auth: au, now: n, signing: sg }), e => e.status === 409);
  // 拒否されたrequestは永続化されず、正規requestは発行できる
  const env = await startRelease(f.startReq(), { repo: a, s, auth: au, now: n, signing: sg });
  assert.equal((await grantOf(env, sg)).schema_version, 'mcs.start-grant.v3');
});

test('start: 2件目の並行startはtenant/slot guardで拒否', async t => {
  const f = await startFixture(t);
  const req1 = f.startReq();
  await startRelease(req1, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  // 別operation_id/attempt_keyの2件目: tenant未解決op存在で拒否
  const req2 = f.startReq({ operation_id: uuid(), request_id: uuid(),
    preflight: { ...f.preflight, local_preflight_id: uuid() },
    preflight_sha256: await hashAutoV3('prepared-public', { ...f.preflight, local_preflight_id: uuid() }) });
  // preflight変更でsha不一致になるため正規の別requestを構成し直す
  const pf2 = { ...f.preflight, local_preflight_id: uuid(), local_backup_evidence_id: uuid() };
  const req3 = f.startReq({ operation_id: uuid(), request_id: uuid(), preflight: pf2,
    preflight_sha256: await hashAutoV3('prepared-public', pf2) });
  await assert.rejects(() => startRelease(req3, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign }),
    e => e.status === 409);
});

// ---- C6 status/cancel/result/health ----
test('AT109: pauseがsigning_reserved→grant commit間に挟まると敗者の署名bytesを返さない', async t => {
  const f = await startFixture(t);
  const req = f.startReq();
  // Phase A(start_reserve)commit直後にbeforeBatchを仕掛け、Phase C(start_commit)
  // のbatch開始前にrolloutをpause状態へ進める(pause actionのstatus/epoch更新を再現)。
  f.x.db.afterCommit = async () => {
    f.x.db.beforeBatch = async () => {
      f.x.db.sqlite.prepare(`UPDATE mcs_rollouts SET status='paused',pause_reason='OPERATOR_PAUSE',pre_pause_status='active',
        revision=revision+1,authorization_epoch=authorization_epoch+1,updated_at=? WHERE rollout_id=?`)
        .run(NOW, ROLLOUT_ID);
    };
  };
  // CAS敗者: 署名grantは生成されたがcommitされず、呼出側へgrant bytesは返らない
  await assert.rejects(() => startRelease(req, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign }));
  const op = f.x.db.sqlite.prepare('SELECT phase,slot_held,grant_envelope,grant_sha256 FROM mcs_auto_operations WHERE operation_id=?').get(req.operation_id);
  assert.equal(op.phase, 'released_prestart'); assert.equal(op.slot_held, 0);
  assert.equal(op.grant_envelope, null); assert.equal(op.grant_sha256, null);
  assert.equal(f.x.db.sqlite.prepare(`SELECT state FROM mcs_auto_attempts WHERE operation_id=?`).get(req.operation_id).state, 'terminal');
  assert.equal(f.x.db.sqlite.prepare(`SELECT COUNT(*) c FROM mcs_auto_tenant_slots WHERE environment=?`).get(ENV_NAME).c, 0);
  // 対照: grant発行済みのoperationはpause後もgrant束縛のresultを受理する(TTL内残存)
  const g = await startedOp(t);
  g.f.x.db.sqlite.prepare(`UPDATE mcs_rollouts SET status='paused',pause_reason='OPERATOR_PAUSE',pre_pause_status='active',
    revision=revision+1,authorization_epoch=authorization_epoch+1,updated_at=? WHERE rollout_id=?`).run(NOW, ROLLOUT_ID);
  const res = await resultRelease(outcomeReq(g.req.operation_id, g.grant), { repo: g.f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: g.f.sign });
  assert.equal((await ackOf(res, g.f.sign)).state, 'received');
});

// AT047: consent撤回がsigning_reserved→grant commit間に挟まると、
// Phase CのstateGuardがenrollment state/consent束縛をcommit時点で再検査し
// CAS敗者となる — 署名grant bytesを返さずreleased_prestartへ閉じる。
// (撤回後の旧grant利用可否・SPENT保全はMCS側owner state責務)
test('AT047: consent撤回がgrant commit間に挟まるとstartはfail-closed', async t => {
  const f = await startFixture(t);
  const req = f.startReq();
  f.x.db.afterCommit = async () => {
    f.x.db.beforeBatch = async () => {
      // revokeConsentのenrollmentへの効果を再現(state→revoked)
      f.x.db.sqlite.prepare(`UPDATE mcs_auto_enrollments SET state='revoked',local_consent_epoch=local_consent_epoch+1,updated_at=?`).run(NOW);
    };
  };
  await assert.rejects(() => startRelease(req, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign }));
  const op = f.x.db.sqlite.prepare('SELECT phase,slot_held,grant_envelope,grant_sha256 FROM mcs_auto_operations WHERE operation_id=?').get(req.operation_id);
  assert.equal(op.phase, 'released_prestart'); assert.equal(op.slot_held, 0);
  assert.equal(op.grant_envelope, null); assert.equal(op.grant_sha256, null);
  assert.equal(f.x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_tenant_slots').get().c, 0);
  // 撤回後の新規startもenrollment active要件で拒否される(404 ENROLLMENT_NOT_FOUND)
  await assert.rejects(() => startRelease(f.startReq(), { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign }), e => e.status === 404);
});

async function startedOp(t, fixtureOpts = {}) {
  const f = await startFixture(t, fixtureOpts);
  const req = f.startReq();
  const env = await startRelease(req, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  const grant = await grantOf(env, f.sign);
  return { f, req, env, grant };
}
const statusReq = (op, kind, objectId, over = {}) => ({ schema_version: 'mcs.status-request.v3',
  request_id: uuid(), request_nonce: H2, scope: SCOPE, operation_id: op, kind, object_id: objectId, ...over });
async function statusOf(env, sign) {
  return verifyAutoEnvelope(env, { purpose: 'mcs-auto-status-v3', pins: sign.pins, now: NOW, expected: { schema_version: 'mcs.operation-status.v3' } });
}

test('status: grant_issued operationの署名statusを返す', async t => {
  const { f, req, grant } = await startedOp(t);
  const env = await statusRelease(statusReq(req.operation_id, 'start', grant.grant_id),
    { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  const st = await statusOf(env, f.sign);
  assert.equal(st.state, 'granted'); assert.equal(st.operation_id, req.operation_id);
  assert.equal(st.kind, 'start'); assert.equal(st.object_id, grant.grant_id);
  assert.equal(st.object_sha256, f.x.db.sqlite.prepare('SELECT grant_sha256 FROM mcs_auto_operations WHERE operation_id=?').get(req.operation_id).grant_sha256);
  assert.ok(st.expires_at - st.issued_at <= 60000);
  // 未知operationはnot_found+object_sha256=null
  const nf = await statusRelease(statusReq(uuid(), 'start', uuid()),
    { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  const st2 = await statusOf(nf, f.sign);
  assert.equal(st2.state, 'not_found'); assert.equal(st2.object_sha256, null);
  // object_id不一致もnot_found
  const bad = await statusRelease(statusReq(req.operation_id, 'start', uuid()),
    { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  assert.equal((await statusOf(bad, f.sign)).state, 'not_found');
});

function abortReq(op, startReqRow, grant, over = {}) {
  return { schema_version: 'mcs.prestart-abort.v3', request_id: uuid(), request_nonce: H2, scope: SCOPE,
    operation_id: op.operation_id, start_request_id: startReqRow.request_id, grant_id: grant.grant_id,
    prepare_nonce: H2, execution_revision: 1, local_abort_receipt_id: uuid(),
    reason: 'EXPIRED_BEFORE_START', observed_at: NOW - 1000, ...over };
}

test('cancel-prestart: 未消費grantを取消しreceipt+署名statusを返す', async t => {
  const { f, req, grant } = await startedOp(t);
  const abort = abortReq(req, req, grant);
  const env = await cancelPrestart(abort, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  const st = await statusOf(env, f.sign);
  assert.equal(st.state, 'cancelled_prestart'); assert.equal(st.kind, 'prestart_abort');
  assert.equal(st.object_id, abort.local_abort_receipt_id);
  const op = f.x.db.sqlite.prepare('SELECT phase,slot_held FROM mcs_auto_operations WHERE operation_id=?').get(req.operation_id);
  assert.equal(op.phase, 'cancelled'); assert.equal(op.slot_held, 0);
  assert.equal(f.x.db.sqlite.prepare('SELECT count(*) c FROM mcs_auto_tenant_slots WHERE tenant_id=?').get(TENANT).c, 0);
  assert.equal(f.x.db.sqlite.prepare("SELECT state FROM mcs_auto_attempts WHERE operation_id=?").get(req.operation_id).state, 'terminal');
  assert.equal(f.x.db.sqlite.prepare("SELECT status FROM mcs_rollout_assignments WHERE assignment_id=?").get(ASSIGNMENT_ID).status, 'assigned');
  // replay: 同一requestは保存receiptからstatusを再構成
  const replay = await cancelPrestart(abort, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  const st2 = await statusOf(replay, f.sign);
  assert.equal(st2.state, 'cancelled_prestart'); assert.equal(st2.object_sha256, st.object_sha256);
  // 異bytes同request_idは409、開始済み相当の再abortも409
  await assert.rejects(() => cancelPrestart({ ...abort, reason: 'REVOKED_BEFORE_START' }, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign }),
    e => e.status === 409 && e.code === 'ABORT_CONFLICT');
  await assert.rejects(() => cancelPrestart(abortReq(req, req, grant), { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign }),
    e => e.status === 409);
});

function outcomeReq(opId, grant, over = {}) {
  return { schema_version: 'mcs.outcome.v3', report_id: uuid(), request_nonce: H2, report_sequence: 1,
    scope: SCOPE, operation_id: opId, grant_id: grant.grant_id, attempt_key: grant.attempt_key,
    target: grant.target, installed: grant.target, verified_installed: grant.target,
    state: 'verified', readiness: 'ready', runtime_generation: grant.runtime_generation,
    started_at: NOW - 2000, observed_at: NOW - 1000, verified_at: NOW - 1500,
    local_proof_id: uuid(), error_code: 'NONE', rollout: grant.rollout, ...over };
}
async function ackOf(env, sign) {
  return verifyAutoEnvelope(env, { purpose: 'mcs-auto-ack-v3', pins: sign.pins, now: NOW, expected: { schema_version: 'mcs.outcome-ack.v3' } });
}

test('result: verified Outcomeを記録し署名OutcomeAckを返す', async t => {
  const { f, req, grant } = await startedOp(t);
  const outcome = outcomeReq(req.operation_id, grant);
  const env = await resultRelease(outcome, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  const ack = await ackOf(env, f.sign);
  assert.equal(ack.state, 'received'); assert.equal(ack.report_id, outcome.report_id);
  assert.equal(ack.request_id, outcome.report_id); assert.equal(ack.request_nonce, outcome.request_nonce);
  assert.equal(ack.outcome_sha256, await digest(canonicalAuto(outcome, { definition: 'Outcome' })));
  const op = f.x.db.sqlite.prepare('SELECT phase,slot_held FROM mcs_auto_operations WHERE operation_id=?').get(req.operation_id);
  assert.equal(op.phase, 'verified'); assert.equal(op.slot_held, 0);
  assert.equal(f.x.db.sqlite.prepare("SELECT status FROM mcs_rollout_assignments WHERE assignment_id=?").get(ASSIGNMENT_ID).status, 'completed');
  assert.equal(f.x.db.sqlite.prepare("SELECT state FROM mcs_auto_attempts WHERE operation_id=?").get(req.operation_id).state, 'consumed');
  // replayは同一reportのackを再構成
  const replay = await resultRelease(outcome, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  const ack2 = await ackOf(replay, f.sign);
  assert.equal(ack2.outcome_sha256, ack.outcome_sha256); assert.equal(ack2.received_at, ack.received_at);
  await assert.rejects(() => resultRelease({ ...outcome, local_proof_id: uuid() }, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign }),
    e => e.status === 409 && e.code === 'RESULT_CONFLICT');
});

test('result: commit時点で高位sequenceが先に確定した遅延reportを拒否', async t => {
  const { f, req, grant } = await startedOp(t);
  const outcome = outcomeReq(req.operation_id, grant);
  const originalCommit = f.x.repo.commit.bind(f.x.repo);
  let injected = false;
  f.x.repo.commit = async (...args) => {
    if (!injected) {
      injected = true;
      // precheck後・commit前に別requestの高位reportが確定した競合を再現する。
      f.x.db.sqlite.prepare(`INSERT INTO mcs_auto_outcomes(tenant_id,device_id,report_id,operation_id,report_sequence,report_raw,report_sha256,grant_id,issued_grant_sha256,received_at,adopted_state)
        VALUES(?,?,?,?,2,'{}',?,?,?,?,'verified')`)
        .run(TENANT, DEVICE, uuid(), req.operation_id, H2, grant.grant_id, H3, NOW);
    }
    return originalCommit(...args);
  };
  await assert.rejects(() => resultRelease(outcome, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign }),
    e => e.status === 409);
  assert.equal(f.x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_outcomes WHERE operation_id=? AND report_sequence=1')
    .get(req.operation_id).c, 0);
});

test('result: SEM24-26の不整合・binding違反を拒否', async t => {
  const { f, req, grant } = await startedOp(t);
  const a = f.x.repo, s = S, au = auth(uuid()), n = NOW, sg = f.sign;
  // verifiedなのにreadiness!=ready(schema semanticまたはbinding検査で拒否)
  await assert.rejects(() => resultRelease(outcomeReq(req.operation_id, grant, { readiness: 'unknown' }), { repo: a, s, auth: au, now: n, signing: sg }), e => e.status === 409 || e.status === 422);
  // unknownはverified_at=null+error!=NONE必須
  await assert.rejects(() => resultRelease(outcomeReq(req.operation_id, grant, { state: 'unknown', readiness: 'unknown', verified_at: null, error_code: 'NONE' }), { repo: a, s, auth: au, now: n, signing: sg }), e => e.status === 409 || e.status === 422);
  await assert.rejects(() => resultRelease(outcomeReq(req.operation_id, grant, { grant_id: uuid() }), { repo: a, s, auth: au, now: n, signing: sg }), e => e.status === 409);
  await assert.rejects(() => resultRelease(outcomeReq(req.operation_id, grant, { runtime_generation: 99 }), { repo: a, s, auth: au, now: n, signing: sg }), e => e.status === 409);
  // 正常unknownはslotを保持したままunknown phaseへ
  const unk = outcomeReq(req.operation_id, grant, { state: 'unknown', readiness: 'unknown', verified_at: null,
    installed: null, verified_installed: null, error_code: 'RESULT_UNKNOWN' });
  const env = await resultRelease(unk, { repo: a, s, auth: au, now: n, signing: sg });
  assert.equal((await ackOf(env, sg)).state, 'received');
  const op = f.x.db.sqlite.prepare('SELECT phase,slot_held FROM mcs_auto_operations WHERE operation_id=?').get(req.operation_id);
  assert.equal(op.phase, 'unknown'); assert.equal(op.slot_held, 1);
});

function healthObs(opId, grant, seq, over = {}) {
  return { schema_version: 'mcs.health-observation.v3', report_id: uuid(), request_nonce: H2,
    health_sequence: seq, scope: SCOPE, rollout: grant.rollout, operation_id: opId,
    grant_id: grant.grant_id, target: grant.target, runtime_generation: grant.runtime_generation,
    boot_id: grant.boot_id, local_runtime_proof_id: uuid(), status: 'healthy', reason_code: 'NONE',
    observed_at: NOW - 500, ...over };
}
async function healthAckOf(env, sign) {
  return verifyAutoEnvelope(env, { purpose: 'mcs-auto-health-ack-v3', pins: sign.pins, now: NOW, expected: { schema_version: 'mcs.health-ack.v3' } });
}

test('health: 単調sequenceでheadを更新し署名ackを返す', async t => {
  const { f, req, grant } = await startedOp(t);
  const a = f.x.repo, s = S, au = auth(uuid()), n = NOW, sg = f.sign;
  const headOf = () => f.x.db.sqlite.prepare('SELECT * FROM mcs_auto_health_heads WHERE operation_id=?').get(req.operation_id);
  // verified前のhealthy観測はheadへ記録するがhealthy_sinceは立たない(ROL06)
  const obs0 = healthObs(req.operation_id, grant, 1);
  await healthRelease(obs0, { repo: a, s, auth: au, now: n, signing: sg });
  assert.equal(headOf().status, 'healthy'); assert.equal(headOf().healthy_since, null);
  // verified outcome受領後のfresh healthyで連続区間が始まる
  await resultRelease(outcomeReq(req.operation_id, grant), { repo: a, s, auth: au, now: n, signing: sg });
  const obs1 = healthObs(req.operation_id, grant, 2);
  const env1 = await healthRelease(obs1, { repo: a, s, auth: au, now: n, signing: sg });
  const ack1 = await healthAckOf(env1, sg);
  assert.equal(ack1.report_id, obs1.report_id); assert.equal(ack1.request_id, obs1.report_id);
  assert.equal(ack1.observation_sha256, await digest(canonicalAuto(obs1, { definition: 'HealthObservation' })));
  let head = headOf();
  assert.equal(head.latest_sequence, 2); assert.equal(head.status, 'healthy'); assert.equal(head.healthy_since, NOW);
  // 同一観測replayはack再構成、seq増加で更新、staleは409
  const replay = await healthRelease(obs1, { repo: a, s, auth: au, now: n, signing: sg });
  assert.equal((await healthAckOf(replay, sg)).observation_sha256, ack1.observation_sha256);
  assert.equal(headOf().healthy_since, NOW);
  const obs2 = healthObs(req.operation_id, grant, 3, { status: 'degraded', reason_code: 'SERVICE_NOT_READY' });
  await healthRelease(obs2, { repo: a, s, auth: au, now: n, signing: sg });
  head = headOf();
  assert.equal(head.latest_sequence, 3); assert.equal(head.status, 'degraded'); assert.equal(head.healthy_since, null);
  await assert.rejects(() => healthRelease(healthObs(req.operation_id, grant, 2), { repo: a, s, auth: au, now: n, signing: sg }),
    e => e.status === 409 && e.code === 'HEALTH_STALE');
  // binding違反(generationは束縛、boot_idは連続区間リセットとして受理される)
  await assert.rejects(() => healthRelease(healthObs(req.operation_id, grant, 4, { runtime_generation: 99 }), { repo: a, s, auth: au, now: n, signing: sg }),
    e => e.status === 409);
});

test('health: boot変更・鮮度切れ・受信gapで連続区間をリセットする', async t => {
  const { f, req, grant } = await startedOp(t);
  const a = f.x.repo, s = S, au = auth(uuid()), n = NOW, sg = f.sign;
  const headOf = () => f.x.db.sqlite.prepare('SELECT * FROM mcs_auto_health_heads WHERE operation_id=?').get(req.operation_id);
  await resultRelease(outcomeReq(req.operation_id, grant), { repo: a, s, auth: au, now: n, signing: sg });
  // 区間1: fresh healthyで開始
  await healthRelease(healthObs(req.operation_id, grant, 1), { repo: a, s, auth: au, now: n, signing: sg });
  assert.equal(headOf().healthy_since, NOW);
  // boot変更は束縛違反ではなく区間リセット: 新bootのfresh healthyで新区間
  await healthRelease(healthObs(req.operation_id, grant, 2, { boot_id: H2, observed_at: NOW - 400 }), { repo: a, s, auth: au, now: n, signing: sg });
  assert.equal(headOf().healthy_since, NOW);
  // 鮮度切れ(観測が600秒超前)のhealthyは区間を継続しない
  await healthRelease(healthObs(req.operation_id, grant, 3, { observed_at: NOW - 700000 }), { repo: a, s, auth: au, now: n, signing: sg });
  assert.equal(headOf().healthy_since, null);
  // 未来時刻の観測もfreshにしない(記録上のobserved_atが未来へ進むため後続は後退扱い)
  await healthRelease(healthObs(req.operation_id, grant, 4, { observed_at: NOW + 60000 }), { repo: a, s, auth: au, now: n, signing: sg });
  assert.equal(headOf().healthy_since, null);
  // 時計が追いついた後のfresh healthyで再開
  const later = NOW + 70000;
  await healthRelease(healthObs(req.operation_id, grant, 5, { observed_at: NOW + 65000 }), { repo: a, s, auth: au, now: later, signing: sg });
  assert.equal(headOf().healthy_since, later);
});

test('AT131: health観測のscope/op/target/rollout binding違反は拒否する', async t => {
  const { f, req, grant } = await startedOp(t);
  const a = f.x.repo, s = S, au = auth(uuid()), n = NOW, sg = f.sign;
  // 正常系: seq1を受理してheadを確立
  await healthRelease(healthObs(req.operation_id, grant, 1), { repo: a, s, auth: au, now: n, signing: sg });
  const headOf = () => f.x.db.sqlite.prepare('SELECT latest_sequence FROM mcs_auto_health_heads WHERE operation_id=?').get(req.operation_id);
  const before = headOf().latest_sequence;
  // 別device: scope.device_idが認証deviceと不一致 → 403(操作行・head不変)
  await assert.rejects(() => healthRelease(healthObs(req.operation_id, grant, 2, { scope: { ...SCOPE, device_id: uuid() } }),
    { repo: a, s, auth: au, now: n, signing: sg }), e => e.status === 403);
  // 別operation: grant束縛が一致しないopを参照 → 409(BINDING_MISMATCH/OPERATION_STATE)
  await assert.rejects(() => healthRelease(healthObs(uuid(), grant, 2), { repo: a, s, auth: au, now: n, signing: sg }),
    e => e.status === 409);
  // 別target release_id → BINDING_MISMATCH
  await assert.rejects(() => healthRelease(healthObs(req.operation_id, grant, 2, { target: { ...grant.target, release_id: H } }),
    { repo: a, s, auth: au, now: n, signing: sg }), e => e.status === 409 && e.code === 'BINDING_MISMATCH');
  // 別rollout_id → BINDING_MISMATCH
  await assert.rejects(() => healthRelease(healthObs(req.operation_id, grant, 2, { rollout: { ...grant.rollout, rollout_id: uuid() } }),
    { repo: a, s, auth: au, now: n, signing: sg }), e => e.status === 409 && e.code === 'BINDING_MISMATCH');
  // 別grant_id → BINDING_MISMATCH
  await assert.rejects(() => healthRelease(healthObs(req.operation_id, grant, 2, { grant_id: uuid() }),
    { repo: a, s, auth: au, now: n, signing: sg }), e => e.status === 409 && e.code === 'BINDING_MISMATCH');
  assert.equal(headOf().latest_sequence, before);
});

test('health: commit時点でoperationが終端化した遅延観測を拒否', async t => {
  const { f, req, grant } = await startedOp(t);
  const originalCommit = f.x.repo.commit.bind(f.x.repo);
  let injected = false;
  f.x.repo.commit = async (...args) => {
    if (!injected) {
      injected = true;
      // precheck後・commit前に別requestのcancelled_no_effect outcomeが確定した競合を再現する。
      f.x.db.sqlite.prepare("UPDATE mcs_auto_operations SET phase='cancelled',slot_held=0 WHERE operation_id=?")
        .run(req.operation_id);
    }
    return originalCommit(...args);
  };
  await assert.rejects(() => healthRelease(healthObs(req.operation_id, grant, 1), { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign }),
    e => e.status === 409);
  assert.equal(f.x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_health_heads WHERE operation_id=?').get(req.operation_id).c, 0);
});

// ---- C6 artifact ----
import { artifactRelease } from '../fleet/releases/auto/releases.js';

function artifactReq(releaseId, artifact, over = {}) {
  return { schema_version: 'mcs.read-artifact-request.v3', request_id: uuid(), request_nonce: H2,
    scope: SCOPE, release_id: releaseId, artifact_sha256: artifact.sha256, artifact_size: artifact.size, ...over };
}

async function seedArtifactObject(x, artifact) {
  // 2 chunkに分割した合成artifact bytesをobject storeへ置きready化する
  const full = new Uint8Array(3000);
  for (let i = 0; i < full.length; i++) full[i] = i % 251;
  const c1 = full.slice(0, 2000), c2 = full.slice(2000);
  const store = new Map();
  const chunks = [
    { index: 0, bytes: c1, sha: await digest(c1) },
    { index: 1, bytes: c2, sha: await digest(c2) },
  ];
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_objects(publication_id,object_sha256,manifest_raw,manifest_sha256,size,status,revision,retention_class)
    VALUES(?,?,?, ?, ?, 'ready', 1, 'release')`)
    .run(PUB_ID, artifact.sha256, JSON.stringify({ chunks: chunks.map(c => ({ index: c.index, sha256: c.sha, size: c.bytes.length })) }), H3, artifact.size);
  for (const c of chunks) {
    const key = `mcs-auto/v3/${PUB_ID}/${artifact.sha256}/${c.index}-${c.sha}`;
    store.set(key, c.bytes);
    x.db.sqlite.prepare('INSERT INTO mcs_auto_chunks(publication_id,object_sha256,chunk_index,chunk_sha256,size,r2_key,uploaded) VALUES(?,?,?,?,?,?,1)')
      .run(PUB_ID, artifact.sha256, c.index, c.sha, c.bytes.length, key);
  }
  return { store, full };
}

test('artifact: 束縛したartifact bytesを返す', async t => {
  // 実bytesのdigestをcore.artifactへ焼き込み、ReleaseRef束縛とbytes検証を両立させる
  const full = new Uint8Array(3000);
  for (let i = 0; i < full.length; i++) full[i] = i % 251;
  const artifact = { sha256: await digest(full), size: full.length };
  const core = { ...CORE, artifact };
  const f = await fullFixture(t, { core });
  const { store } = await seedArtifactObject(f.x, artifact);
  const req = artifactReq(f.releaseId, artifact);
  const res = await artifactRelease(req, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, store });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-type'), 'application/octet-stream');
  const got = new Uint8Array(await res.arrayBuffer());
  assert.equal(got.length, full.length);
  assert.equal(await digest(got), artifact.sha256);
  // artifact digest/size不一致は409、store未設定は503
  await assert.rejects(() => artifactRelease(artifactReq(f.releaseId, { sha256: H2, size: 1 }), { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, store }), e => e.status === 409);
  await assert.rejects(() => artifactRelease(req, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW }), e => e.status === 503);
});

test('reconcile: TTL超過のsigning_reserved孤児を終端化しreplayをSTART_CONFLICTへ', async t => {
  const f = await startFixture(t);
  const req = f.startReq();
  await startRelease(req, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  // phase C未commitの孤児を再現: grant未確定のsigning_reservedへ巻き戻す
  const old = NOW - 120000;
  f.x.db.sqlite.prepare("UPDATE mcs_auto_operations SET phase='signing_reserved',grant_envelope=NULL,slot_held=1,updated_at=? WHERE operation_id=?").run(old, req.operation_id);
  f.x.db.sqlite.prepare("UPDATE mcs_auto_start_requests SET grant_raw=NULL,response_sha256=NULL WHERE request_id=?").run(req.request_id);
  f.x.db.sqlite.prepare("UPDATE mcs_auto_attempts SET state='reserved',terminal_at=NULL WHERE operation_id=?").run(req.operation_id);
  f.x.db.sqlite.prepare("UPDATE mcs_rollout_assignments SET status='in_progress',current_operation_id=? WHERE assignment_id=?").run(req.operation_id, ASSIGNMENT_ID);
  // TTL未満の窓では掃除しない
  assert.equal(await reconcileOrphanedStarts(f.x.repo, TENANT, NOW, { ttlMs: 300000 }), 0);
  // TTL超過で終端化: phase/slot/attempt/assignmentが解放される
  assert.equal(await reconcileOrphanedStarts(f.x.repo, TENANT, NOW), 1);
  const op = f.x.db.sqlite.prepare('SELECT * FROM mcs_auto_operations WHERE operation_id=?').get(req.operation_id);
  assert.equal(op.phase, 'released_prestart'); assert.equal(op.slot_held, 0);
  assert.equal(f.x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_tenant_slots').get().c, 0);
  assert.equal(f.x.db.sqlite.prepare('SELECT state FROM mcs_auto_attempts WHERE operation_id=?').get(req.operation_id).state, 'terminal');
  assert.equal(f.x.db.sqlite.prepare('SELECT status,current_operation_id FROM mcs_rollout_assignments WHERE assignment_id=?').get(ASSIGNMENT_ID).status, 'assigned');
  // replayはSTART_PENDINGではなくSTART_CONFLICT(新request_idを促す)
  await assert.rejects(() => startRelease(req, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign }),
    e => e.status === 409 && e.code === 'START_CONFLICT');
});

test('reconcile: grant_issuedとTTL内のsigning_reservedは対象外', async t => {
  const f = await startFixture(t);
  const req = f.startReq();
  await startRelease(req, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  // grant_issuedはreconcilerの対象外(通常のresult/cancel経路が終端化する)
  assert.equal(await reconcileOrphanedStarts(f.x.repo, TENANT, NOW + 86400000), 0);
  const op = f.x.db.sqlite.prepare('SELECT phase,slot_held FROM mcs_auto_operations WHERE operation_id=?').get(req.operation_id);
  assert.equal(op.phase, 'grant_issued'); assert.equal(op.slot_held, 1);
});

test('select: tenant_canary_soak未経過の非canaryはCOHORT_WAIT、canary verified+soak後はcandidate', async t => {
  const DEVICE2 = uuid(), ASG2 = uuid(), OP2 = uuid();
  const { x, sign, consentId, releaseId } = await fullFixture(t, {
    rollout: { stage: 'pilot' }, assignment: { stage: 'pilot' } });
  seedWave(x, { stage: 'pilot' });
  const devRow = (device, rank) => x.db.sqlite.prepare(`INSERT INTO mcs_rollout_devices(rollout_id,tenant_id,installation_id,device_id,
    product,trust_domain,environment,stream_id,realm_epoch,scope,profile_sha256,consent_sha256,qualification_sha256,device_rank,eligibility_sha256)
    VALUES(?,?,?,?,'hermes-mcs',?,?,?,?,?,?,?,?,?,?)`)
    .run(ROLLOUT_ID, TENANT, INSTALL, device, TD, ENV_NAME, STREAM, REALM, JSON.stringify(SCOPE),
      PROFILE.profile_sha256, H3, H3, rank, H3);
  devRow(DEVICE2, 1); devRow(DEVICE, 2); // DEVICE2がcanary(device_rank最小)
  x.db.sqlite.prepare(`INSERT INTO mcs_rollout_assignments(assignment_id,rollout_id,tenant_id,installation_id,device_id,
    product,trust_domain,environment,stream_id,target_release_id,profile_sha256,assigned_stage,wave_index,cohort_sha256,
    rollout_policy_sha256,allocation_epoch,assigned_at,start_by,status,current_operation_id)
    VALUES(?,?,?,?,?,'hermes-mcs',?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(ASG2, ROLLOUT_ID, TENANT, INSTALL, DEVICE2, TD, ENV_NAME, STREAM, releaseId, PROFILE.profile_sha256,
      'pilot', 1, H3, x.policySha, 1, NOW, null, 'assigned', null);
  // canary未完了 → 非canaryのDEVICEはCOHORT_WAIT
  const env1 = await selectRelease(selectReq({ consentId }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  const offer1 = await offerOf(env1, sign);
  assert.equal(offer1.status, 'none'); assert.equal(offer1.reason, 'COHORT_WAIT');
  // canaryをverified+healthy_since soak済みへ
  x.db.sqlite.prepare(`UPDATE mcs_rollout_assignments SET status='completed',current_operation_id=? WHERE assignment_id=?`).run(OP2, ASG2);
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_operations(tenant_id,device_id,operation_id,product,trust_domain,environment,stream_id,
    installation_id,realm_epoch,rollout_id,target_release_id,request_hash,phase,slot_held,execution_revision,revision,created_at,updated_at)
    VALUES(?,?,?,'hermes-mcs',?,?,?,?,?,?,?,?,'verified',0,1,1,?,?)`)
    .run(TENANT, DEVICE2, OP2, TD, ENV_NAME, STREAM, INSTALL, REALM, ROLLOUT_ID, 'a'.repeat(64), 'b'.repeat(64), NOW - 4000000, NOW - 4000000);
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_health_heads(tenant_id,device_id,operation_id,latest_sequence,observation_sha256,boot_id,runtime_generation,observed_at,received_at,healthy_since,status,revision)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,1)`)
    .run(TENANT, DEVICE2, OP2, 1, 'c'.repeat(64), 'boot', 1, NOW - 1000, NOW - 1000, NOW - 3700000, 'healthy');
  const env2 = await selectRelease(selectReq({ consentId }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  const offer2 = await offerOf(env2, sign);
  assert.equal(offer2.status, 'candidate'); assert.equal(offer2.reason, 'ELIGIBLE');
});

// AT105: migration 0034でone_active_deviceをinstallation単位へ変更後、
// 同tenant・別installationの2台目deviceがdevices active認証を通り
// enrollment/cohort/assignment経路を完走する。tenant slot
// (mcs_auto_tenant_slots unique tenant+environment・max_parallel_per_tenant=1)
// が同tenant内のstartを直列化し、第1opのverified終端でslot解放後に
// 第2deviceが前進できることをe2eで確認する。
test('AT105: 同tenant別installationのdeviceがslot直列化の下でstartできる', async t => {
  const INSTALL_B = 'install-b', DEVICE_B = uuid(), KEY_B = uuid(), ASG_B = uuid();
  const f = await startFixture(t);
  const reqA = f.startReq();
  const envA = await startRelease(reqA, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  const grantA = await grantOf(envA, f.sign);
  assert.equal(f.x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_tenant_slots WHERE tenant_id=?').get(TENANT).c, 1);

  // ---- device B: 同tenant・別installationの完全fixture ----
  const SCOPE_B = { ...SCOPE, installation: INSTALL_B, device_id: DEVICE_B };
  const sB = { ...S, installation: INSTALL_B };
  f.x.db.sqlite.prepare("INSERT INTO installations VALUES('self','install-b','synthetic','Synthetic B')").run();
  f.x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,'install-b','synthetic','Synthetic-B','active',?)")
    .run(TENANT, DEVICE_B, NOW);
  const ciphertextB = await encryptKey(f.x.env, { tenant: TENANT, environment: ENV_NAME }, DEVICE_B, KEY_B, KEY);
  f.x.db.sqlite.prepare(`INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch)
    VALUES(?,?,?,1,'active',?,?,?,?,?)`).run(TENANT, DEVICE_B, KEY_B, ciphertextB, f.x.env.KEK_ID, await digest(bytes(KEY)), NOW, REALM);
  const authB = nonce => ({ device: DEVICE_B, key: KEY_B, epoch: 1,
    credential: { ciphertext: ciphertextB, realm_epoch: REALM }, signedAt: NOW, nonce,
    requestHash: H2, allowed: "d.state='active' AND c.status='active'" });
  const consentIdB = uuid();
  const consentB = validateAutoValue({
    schema_version: 'mcs.standing-consent.v3', consent_id: consentIdB, scope: SCOPE_B, profile: PROFILE,
    allowed_class: 'code-only-compatible', timezone: 'Asia/Tokyo',
    windows: [{ weekday: 0, start_minute: 120, end_minute: 240 }],
    max_prepare_seconds: 60, max_prepare_count_24h: 2, max_prepare_seconds_24h: 120,
    local_consent_epoch: 1, policy_epoch: 1, central_policy_id: POLICY_ID, central_policy_sha256: H3,
    confirmation_receipt_id: uuid(), confirmed_at: NOW - 1000, expires_at: NOW + 86400000,
    enabled: true, early_adopter: false, rollout_policy_sha256: H3,
  }, { definition: 'StandingConsent' });
  f.x.db.sqlite.prepare(`INSERT INTO mcs_auto_enrollments(tenant_id,installation_id,device_id,realm_epoch,product,trust_domain,environment,stream_id,
    consent_id,consent_sha256,consent_raw,profile_sha256,profile_raw,local_consent_epoch,central_policy_epoch,state,qualification_id,qualification_sha256,pilot_opt_in,enrollment_revision,expires_at,updated_at)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,1,1,'active',?,?,0,1,NULL,?)`)
    .run(TENANT, INSTALL_B, DEVICE_B, REALM, 'hermes-mcs', TD, ENV_NAME, STREAM,
      consentIdB, await hashAutoV3('standing-consent', consentB), canonicalAuto(consentB, { definition: 'StandingConsent' }),
      PROFILE.profile_sha256, canonicalAuto(PROFILE, { definition: 'Profile' }), uuid(), H3, NOW);
  const rolloutBindingB = { ...f.rolloutBinding, assignment_id: ASG_B };
  f.x.db.sqlite.prepare(`INSERT INTO mcs_rollout_assignments(assignment_id,rollout_id,tenant_id,installation_id,device_id,
    product,trust_domain,environment,stream_id,target_release_id,profile_sha256,assigned_stage,wave_index,cohort_sha256,
    rollout_policy_sha256,allocation_epoch,assigned_at,start_by,status,current_operation_id)
    VALUES(?,?,?,?,?,'hermes-mcs',?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(ASG_B, ROLLOUT_ID, TENANT, INSTALL_B, DEVICE_B, TD, ENV_NAME, STREAM, f.releaseId, PROFILE.profile_sha256,
      'self', 1, H3, f.x.policySha, 1, NOW, null, 'assigned', null);

  // Bのselectはcandidateを返す(enrollment/cohort/assignment経路がdevice Bで完走)
  const envSel = await selectRelease(selectReq({ consentId: consentIdB, scope: SCOPE_B }),
    { repo: f.x.repo, s: sB, auth: authB(uuid()), now: NOW, signing: f.sign });
  assert.equal((await offerOf(envSel, f.sign)).status, 'candidate');

  // BのstartはAのslot占有中に409で拒否される(同tenant直列化)
  const preflightB = { ...f.preflight, rollout: rolloutBindingB };
  const reqB = { ...f.startReq(), request_id: uuid(), operation_id: uuid(), scope: SCOPE_B,
    consent_id: consentIdB, preflight: preflightB,
    preflight_sha256: await hashAutoV3('prepared-public', preflightB),
    attempt_key: await hashAutoV3('automatic-attempt', { scope: SCOPE_B, source_target_commit: f.release.source_commit,
      profile_sha256: PROFILE.profile_sha256, config_contract_sha256: H2, data_contract_sha256: H3 }),
    rollout: rolloutBindingB };
  await assert.rejects(() => startRelease(reqB, { repo: f.x.repo, s: sB, auth: authB(uuid()), now: NOW, signing: f.sign }),
    e => e.status === 409);
  assert.equal(f.x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_start_requests WHERE device_id=?').get(DEVICE_B).c, 0);

  // Aをverified終端→slot解放→Bのstartが成功する(tenant内は直列・解放後は前進)
  await resultRelease(outcomeReq(reqA.operation_id, grantA), { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  const envB = await startRelease(reqB, { repo: f.x.repo, s: sB, auth: authB(uuid()), now: NOW, signing: f.sign });
  assert.equal((await grantOf(envB, f.sign)).operation_id, reqB.operation_id);
  assert.equal(f.x.db.sqlite.prepare('SELECT installation_id FROM mcs_auto_operations WHERE operation_id=?').get(reqB.operation_id).installation_id, INSTALL_B);
});

// AT122 start経路: profile別canaryのsoak未経過の間、非canary deviceの
// startReleaseは409 CANARY_SOAKで拒否される。canary completed+healthyでも
// healthy_since+tenant_canary_soak_ms未経過なら拒否、経過後はgrant受理。
// (0034のinstallation単位化で同tenant 2台目deviceのe2eが可能になった)
test('AT122 start: canary soak未経過の非canary startはCANARY_SOAKで拒否', async t => {
  const INSTALL_B = 'install-b', DEVICE_B = uuid(), KEY_B = uuid(), ASG_B = uuid(), OP_B = uuid();
  const f = await startFixture(t, { fixture: { rollout: { stage: 'pilot' }, assignment: { stage: 'pilot' } } });
  seedWave(f.x, { stage: 'pilot' });
  // cohort: DEVICE_Bがcanary(device_rank最小)、DEVICEは非canary
  const devRow = (device, install, scope, rank) => f.x.db.sqlite.prepare(`INSERT INTO mcs_rollout_devices(rollout_id,tenant_id,installation_id,device_id,
    product,trust_domain,environment,stream_id,realm_epoch,scope,profile_sha256,consent_sha256,qualification_sha256,device_rank,eligibility_sha256)
    VALUES(?,?,?,?,'hermes-mcs',?,?,?,?,?,?,?,?,?,?)`)
    .run(ROLLOUT_ID, TENANT, install, device, TD, ENV_NAME, STREAM, REALM, JSON.stringify(scope),
      PROFILE.profile_sha256, H3, H3, rank, H3);
  const SCOPE_B = { ...SCOPE, installation: INSTALL_B, device_id: DEVICE_B };
  devRow(DEVICE_B, INSTALL_B, SCOPE_B, 1); devRow(DEVICE, INSTALL, SCOPE, 2);
  // device B(canary)のassignmentとfleet側fixture
  f.x.db.sqlite.prepare(`INSERT INTO mcs_rollout_assignments(assignment_id,rollout_id,tenant_id,installation_id,device_id,
    product,trust_domain,environment,stream_id,target_release_id,profile_sha256,assigned_stage,wave_index,cohort_sha256,
    rollout_policy_sha256,allocation_epoch,assigned_at,start_by,status,current_operation_id)
    VALUES(?,?,?,?,?,'hermes-mcs',?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(ASG_B, ROLLOUT_ID, TENANT, INSTALL_B, DEVICE_B, TD, ENV_NAME, STREAM, f.releaseId, PROFILE.profile_sha256,
      'pilot', 1, H3, f.x.policySha, 1, NOW, null, 'assigned', null);
  f.x.db.sqlite.prepare("INSERT INTO installations VALUES('self','install-b','synthetic','Synthetic B')").run();
  f.x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,'install-b','synthetic','Synthetic-B','active',?)")
    .run(TENANT, DEVICE_B, NOW);
  const ciphertextB = await encryptKey(f.x.env, { tenant: TENANT, environment: ENV_NAME }, DEVICE_B, KEY_B, KEY);
  f.x.db.sqlite.prepare(`INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch)
    VALUES(?,?,?,1,'active',?,?,?,?,?)`).run(TENANT, DEVICE_B, KEY_B, ciphertextB, f.x.env.KEK_ID, await digest(bytes(KEY)), NOW, REALM);

  // 非canary(DEVICE)のpilot start要求: stageをpilotへ差し替え
  const bindingP = { ...f.rolloutBinding, stage: 'pilot' };
  const preflightP = { ...f.preflight, rollout: bindingP };
  const reqP = f.startReq({ rollout: bindingP, preflight: preflightP,
    preflight_sha256: await hashAutoV3('prepared-public', preflightP) });
  const startP = () => startRelease(reqP, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  // canary未完了 → CANARY_SOAKで拒否
  await assert.rejects(startP, e => e.status === 409 && e.code === 'CANARY_SOAK');
  // canary completed+healthyでもsoak未経過(healthy_since=NOW-1000) → 依然拒否
  f.x.db.sqlite.prepare(`UPDATE mcs_rollout_assignments SET status='completed',current_operation_id=? WHERE assignment_id=?`).run(OP_B, ASG_B);
  f.x.db.sqlite.prepare(`INSERT INTO mcs_auto_operations(tenant_id,device_id,operation_id,product,trust_domain,environment,stream_id,
    installation_id,realm_epoch,rollout_id,target_release_id,request_hash,phase,slot_held,execution_revision,revision,created_at,updated_at)
    VALUES(?,?,?,'hermes-mcs',?,?,?,?,?,?,?,?,'verified',0,1,1,?,?)`)
    .run(TENANT, DEVICE_B, OP_B, TD, ENV_NAME, STREAM, INSTALL_B, REALM, ROLLOUT_ID, 'a'.repeat(64), 'b'.repeat(64), NOW - 4000000, NOW - 4000000);
  f.x.db.sqlite.prepare(`INSERT INTO mcs_auto_health_heads(tenant_id,device_id,operation_id,latest_sequence,observation_sha256,boot_id,runtime_generation,observed_at,received_at,healthy_since,status,revision)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,1)`)
    .run(TENANT, DEVICE_B, OP_B, 1, 'c'.repeat(64), 'boot', 1, NOW - 1000, NOW - 1000, NOW - 1000, 'healthy');
  await assert.rejects(startP, e => e.status === 409 && e.code === 'CANARY_SOAK');
  // healthy_sinceがsoak(3600000)を経過 → grant受理
  f.x.db.sqlite.prepare('UPDATE mcs_auto_health_heads SET healthy_since=?').run(NOW - 3700000);
  const env = await startP();
  assert.equal((await grantOf(env, f.sign)).operation_id, reqP.operation_id);
});

// AT105 異tenant側: tenant slotは(tenant_id,environment)行のため、
// selfのslot占有中でも別tenant deviceはglobal cap未満でstartを完了できる。
test('AT105: 異tenant deviceはself slot占有中もglobal cap内でstartできる', async t => {
  const TENANT_C = 'other', INSTALL_C = 'inst-c', DEVICE_C = uuid(), KEY_C = uuid(), ASG_C = uuid();
  const f = await startFixture(t);
  const reqA = f.startReq();
  const envA = await startRelease(reqA, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  const grantA = await grantOf(envA, f.sign);
  assert.equal(f.x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_tenant_slots').get().c, 1);

  const SCOPE_C = { ...SCOPE, tenant: TENANT_C, installation: INSTALL_C, device_id: DEVICE_C };
  const sC = { tenant: TENANT_C, installation: INSTALL_C, environment: ENV_NAME };
  f.x.db.sqlite.prepare("INSERT INTO tenants VALUES('other')").run();
  f.x.db.sqlite.prepare("INSERT INTO installations VALUES('other','inst-c','synthetic','Synthetic C')").run();
  f.x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('other',?,'inst-c','synthetic','Synthetic-C','active',?)")
    .run(DEVICE_C, NOW);
  const ciphertextC = await encryptKey(f.x.env, { tenant: TENANT_C, environment: ENV_NAME }, DEVICE_C, KEY_C, KEY);
  f.x.db.sqlite.prepare(`INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch)
    VALUES('other',?,?,1,'active',?,?,?,?,?)`).run(DEVICE_C, KEY_C, ciphertextC, f.x.env.KEK_ID, await digest(bytes(KEY)), NOW, REALM);
  const authC = nonce => ({ device: DEVICE_C, key: KEY_C, epoch: 1,
    credential: { ciphertext: ciphertextC, realm_epoch: REALM }, signedAt: NOW, nonce,
    requestHash: H2, allowed: "d.state='active' AND c.status='active'" });
  const consentIdC = uuid();
  const consentC = validateAutoValue({
    schema_version: 'mcs.standing-consent.v3', consent_id: consentIdC, scope: SCOPE_C, profile: PROFILE,
    allowed_class: 'code-only-compatible', timezone: 'Asia/Tokyo',
    windows: [{ weekday: 0, start_minute: 120, end_minute: 240 }],
    max_prepare_seconds: 60, max_prepare_count_24h: 2, max_prepare_seconds_24h: 120,
    local_consent_epoch: 1, policy_epoch: 1, central_policy_id: POLICY_ID, central_policy_sha256: H3,
    confirmation_receipt_id: uuid(), confirmed_at: NOW - 1000, expires_at: NOW + 86400000,
    enabled: true, early_adopter: false, rollout_policy_sha256: H3,
  }, { definition: 'StandingConsent' });
  f.x.db.sqlite.prepare(`INSERT INTO mcs_auto_enrollments(tenant_id,installation_id,device_id,realm_epoch,product,trust_domain,environment,stream_id,
    consent_id,consent_sha256,consent_raw,profile_sha256,profile_raw,local_consent_epoch,central_policy_epoch,state,qualification_id,qualification_sha256,pilot_opt_in,enrollment_revision,expires_at,updated_at)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,1,1,'active',?,?,0,1,NULL,?)`)
    .run(TENANT_C, INSTALL_C, DEVICE_C, REALM, 'hermes-mcs', TD, ENV_NAME, STREAM,
      consentIdC, await hashAutoV3('standing-consent', consentC), canonicalAuto(consentC, { definition: 'StandingConsent' }),
      PROFILE.profile_sha256, canonicalAuto(PROFILE, { definition: 'Profile' }), uuid(), H3, NOW);
  const rolloutBindingC = { ...f.rolloutBinding, assignment_id: ASG_C };
  f.x.db.sqlite.prepare(`INSERT INTO mcs_rollout_assignments(assignment_id,rollout_id,tenant_id,installation_id,device_id,
    product,trust_domain,environment,stream_id,target_release_id,profile_sha256,assigned_stage,wave_index,cohort_sha256,
    rollout_policy_sha256,allocation_epoch,assigned_at,start_by,status,current_operation_id)
    VALUES(?,?,?,?,?,'hermes-mcs',?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(ASG_C, ROLLOUT_ID, TENANT_C, INSTALL_C, DEVICE_C, TD, ENV_NAME, STREAM, f.releaseId, PROFILE.profile_sha256,
      'self', 1, H3, f.x.policySha, 1, NOW, null, 'assigned', null);

  // selfのslot占有中でもtenant別slot行のためCのstartは成功する(global cap 2未満)
  const preflightC = { ...f.preflight, rollout: rolloutBindingC };
  const reqC = { ...f.startReq(), request_id: uuid(), operation_id: uuid(), scope: SCOPE_C,
    consent_id: consentIdC, preflight: preflightC,
    preflight_sha256: await hashAutoV3('prepared-public', preflightC),
    attempt_key: await hashAutoV3('automatic-attempt', { scope: SCOPE_C, source_target_commit: f.release.source_commit,
      profile_sha256: PROFILE.profile_sha256, config_contract_sha256: H2, data_contract_sha256: H3 }),
    rollout: rolloutBindingC };
  const repoC = new AutoRepository(f.x.db, () => NOW, { tenant: TENANT_C });
  const envC = await startRelease(reqC, { repo: repoC, s: sC, auth: authC(uuid()), now: NOW, signing: f.sign });
  assert.equal((await grantOf(envC, f.sign)).operation_id, reqC.operation_id);
  assert.equal(f.x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_tenant_slots').get().c, 2);
});

// AT127: 同一healthy reportを長時間(24h)後に再送しても、replay判定は
// 鮮度検査より先に行われ、head.received_at/healthy_since/latest_sequenceを
// 前進させず同一observation_sha256のackを再構成する。別bytesはHEALTH_CONFLICT、
// 遅延sequenceはHEALTH_STALEで拒否される。
test('AT127: 同一health reportの24時間後再送はheadを前進させず冪等ackを返す', async t => {
  const { f, req, grant } = await startedOp(t);
  const a = f.x.repo, s = S, au = auth(uuid()), n = NOW, sg = f.sign;
  const headOf = () => f.x.db.sqlite.prepare('SELECT * FROM mcs_auto_health_heads WHERE operation_id=?').get(req.operation_id);
  await resultRelease(outcomeReq(req.operation_id, grant), { repo: a, s, auth: au, now: n, signing: sg });
  const obs = healthObs(req.operation_id, grant, 7);
  const env1 = await healthRelease(obs, { repo: a, s, auth: au, now: n, signing: sg });
  const ack1 = await healthAckOf(env1, sg);
  const head1 = headOf();
  assert.equal(head1.received_at, NOW); assert.equal(head1.latest_sequence, 7);
  // 24時間後に同一bytesを再送: replay経路でack再構成、head不変
  const later = NOW + 86400000;
  const env2 = await healthRelease(obs, { repo: a, s, auth: au, now: later, signing: sg });
  const ack2 = await verifyAutoEnvelope(env2, { purpose: 'mcs-auto-health-ack-v3', pins: sg.pins, now: later, expected: { schema_version: 'mcs.health-ack.v3' } });
  assert.equal(ack2.observation_sha256, ack1.observation_sha256);
  const head2 = headOf();
  assert.equal(head2.received_at, NOW);
  assert.equal(head2.latest_sequence, 7);
  assert.equal(head2.observed_at, head1.observed_at);
  assert.equal(head2.revision, head1.revision);
  assert.equal(head2.healthy_since, head1.healthy_since);
  // 同sequence別bytesはHEALTH_CONFLICT、古いsequenceはHEALTH_STALE
  const obsDiff = healthObs(req.operation_id, grant, 7, { status: 'degraded', reason_code: 'SERVICE_NOT_READY' });
  await assert.rejects(() => healthRelease(obsDiff, { repo: a, s, auth: au, now: later, signing: sg }),
    e => e.status === 409 && e.code === 'HEALTH_CONFLICT');
  await assert.rejects(() => healthRelease(healthObs(req.operation_id, grant, 6), { repo: a, s, auth: au, now: later, signing: sg }),
    e => e.status === 409 && e.code === 'HEALTH_STALE');
});

// AT106: max_parallel_devicesは全campaign共通の未解決数を数えるglobal cap。
// 他tenantの未解決operationが上限へ達すると、自tenantに未解決が無くても
// startReserveGuardのcount guardでstartが拒否される。
test('AT106: 他tenantの未解決opでglobal cap到達時はstartを拒否する', async t => {
  const f = await startFixture(t);
  const ins = f.x.db.sqlite.prepare(`INSERT INTO mcs_auto_operations(tenant_id,device_id,operation_id,product,trust_domain,
    environment,stream_id,installation_id,realm_epoch,target_release_id,request_hash,phase,slot_held,
    execution_revision,revision,created_at,updated_at)
    VALUES(?, ?, ?, 'hermes-mcs','td','synthetic','st',?,'realm-1',?,?,?,?,1,1,?,?)`);
  // max_parallel_devices=2: 別tenantの未解決opを2件seedしてcap到達
  for (const [i, [ten, dev]] of [['tenant-b', 'dev-b1'], ['tenant-c', 'dev-c1']].entries()) {
    ins.run(ten, dev, uuid(), 'inst-' + i, H, H, 'grant_issued', 1, NOW, NOW);
  }
  // self tenantには未解決op無し(per-tenant guardは通る)がglobal capで拒否
  await assert.rejects(() => startRelease(f.startReq(), { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign }),
    e => e.status === 409);
  assert.equal(f.x.db.sqlite.prepare("SELECT COUNT(*) c FROM mcs_auto_operations WHERE tenant_id='self'").get().c, 0);
});

// AT123: verified解放後は同じcount guardを通って次のstartが前進できる。
// cap到達→1件verifiedでslot解放→start受理→再びcap到達で拒否、の往復を確認。
test('AT123: verified解放のたびに後続startがguardを通って前進する', async t => {
  const f = await startFixture(t);
  const ins = f.x.db.sqlite.prepare(`INSERT INTO mcs_auto_operations(tenant_id,device_id,operation_id,product,trust_domain,
    environment,stream_id,installation_id,realm_epoch,target_release_id,request_hash,phase,slot_held,
    execution_revision,revision,created_at,updated_at)
    VALUES(?, ?, ?, 'hermes-mcs','td','synthetic','st',?,'realm-1',?,?,?,?,1,1,?,?)`);
  const ops = [];
  for (const [i, [ten, dev]] of [['tenant-b', 'dev-b1'], ['tenant-c', 'dev-c1']].entries()) {
    const op = uuid(); ops.push(op);
    ins.run(ten, dev, op, 'inst-' + i, H, H, 'grant_issued', 1, NOW, NOW);
  }
  const start = () => startRelease(f.startReq(), { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  await assert.rejects(start, e => e.status === 409); // cap=2到達
  // 1件がverifiedへ遷移(phase確定+slot解放)すると未解決数が1へ下がりstart受理
  f.x.db.sqlite.prepare(`UPDATE mcs_auto_operations SET phase='verified',slot_held=0 WHERE operation_id=?`).run(ops[0]);
  const reqOk = f.startReq();
  const env = await startRelease(reqOk, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  assert.equal((await grantOf(env, f.sign)).operation_id, reqOk.operation_id);
  // 新規startで再びcap=2到達 → 次のstartは拒否(連続開始も同guardを通る)
  await assert.rejects(start, e => e.status === 409);
});

// AT124: 進行中rolloutは発行時に束縛したpublication_idを参照し続ける。
// campaign進行中に別releaseのpublicationが登録されても、既存rolloutの
// assignment/offer/startは旧publicationのrelease_idを返し、新publicationは
// 別rolloutを要して既存campaignへ混入しない。
test('AT124: 進行中rolloutは束縛publicationを維持し新規publicationを混入させない', async t => {
  const { x, sign, consentId, releaseId } = await fullFixture(t);
  // campaign進行中に第2publication(別release/tag/repo)を登録済み状態でseed
  const PUB2 = crypto.randomUUID(), REL2 = 'a'.repeat(64);
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_publications(publication_id,product,trust_domain,environment,stream_id,repo_id,tag,tag_oid,source_commit,
    request_id,request_hash,publisher_policy_sha256,publisher_identity,acceptance_sha256,phase,revision,fencing_token,code_seq,
    core_digest,target_digest,asset_set_sha256,github_release_id,lease_expires_at,created_at,updated_at)
    VALUES(?,'hermes-mcs',?,?,?,2,'v2.1.0',?,?,?,?,?,'pub',?,'registered',1,1,3,?,?,?,NULL,?,?,?)`)
    .run(PUB2, TD, ENV_NAME, STREAM, 'b'.repeat(40), COMMIT, uuid(), H3, H3, H3, REL2, H3, H3, NOW + 60000, NOW, NOW);
  // selectは依然としてrollout束縛の旧publication/releaseを返す
  const env = await selectRelease(selectReq({ consentId }), { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  const offer = await offerOf(env, sign);
  assert.equal(offer.status, 'candidate');
  assert.equal(offer.selected.publication_id, PUB_ID);
  assert.equal(offer.selected.release.release_id, releaseId);
  assert.notEqual(offer.selected.release.release_id, REL2);
  // rollout行のpublication束縛は不変
  assert.equal(x.db.sqlite.prepare('SELECT publication_id FROM mcs_rollouts WHERE rollout_id=?').get(ROLLOUT_ID).publication_id, PUB_ID);
  // assignmentはrollout経由で旧target_release_idに固定済み
  assert.equal(x.db.sqlite.prepare('SELECT target_release_id FROM mcs_rollout_assignments WHERE rollout_id=?').get(ROLLOUT_ID).target_release_id, releaseId);
});

// AT107: grant期限切れ+端末offlineでも、grant_issued以降のoperationは
// durable tableに未解決のまま残り、timer経路ではslotを解放しない。
// reconcileOrphanedStartsはsigning_reserved(pre-grant)のみ掃討する。
// 復帰後のresult報告はoperationが未解決である限り受理される。
test('AT107: grant期限切れofflineでもoperationは未解決のまま残り復帰報告を受理する', async t => {
  const { f, req, grant } = await startedOp(t);
  const a = f.x.repo, s = S, au = auth(uuid()), sg = f.sign;
  const opOf = () => f.x.db.sqlite.prepare('SELECT * FROM mcs_auto_operations WHERE operation_id=?').get(req.operation_id);
  assert.equal(opOf().phase, 'grant_issued');
  assert.equal(opOf().slot_held, 1);
  const later = NOW + 7200000;
  assert.ok(opOf().expires_at <= later);
  // reconcilerはgrant_issuedを対象にしない(対象はsigning_reservedのみ)
  assert.equal(await reconcileOrphanedStarts(a, 'self', later), 0);
  const after = opOf();
  assert.equal(after.phase, 'grant_issued');
  assert.equal(after.slot_held, 1);
  assert.equal(f.x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_tenant_slots').get().c, 1);
  // offline復帰後のresult報告は未解決operationとして受理される
  await resultRelease(outcomeReq(req.operation_id, grant), { repo: a, s, auth: au, now: later, signing: sg });
  assert.equal(opOf().phase, 'verified');
  assert.equal(opOf().slot_held, 0);
});

// AT093: freeze後のcohort増減・新Release出現でも、selectは発行時に束縛した
// 固定assignment/targetを返し続け、startは同一attemptの二重発行を
// ATTEMPT_CONSUMEDで拒否する(二重STARTなし)。
test('AT093: cohort増減・新Release出現後もselect/startは固定assignmentを維持し二重STARTしない', async t => {
  const f = await startFixture(t);
  // cohort増加: 別tenantのenrollment登録(凍結cohort外・当該deviceのselectに無関係)
  const scopeB = { product: 'hermes-mcs', tenant: 'tenant-b', installation: 'inst-b', device_id: uuid(), realm_epoch: REALM, environment: ENV_NAME, stream_id: STREAM };
  const consentB = validateAutoValue({ schema_version: 'mcs.standing-consent.v3', consent_id: uuid(), scope: scopeB, profile: PROFILE,
    allowed_class: 'code-only-compatible', timezone: 'Asia/Tokyo',
    windows: [{ weekday: 0, start_minute: 120, end_minute: 240 }],
    max_prepare_seconds: 60, max_prepare_count_24h: 2, max_prepare_seconds_24h: 120,
    local_consent_epoch: 1, policy_epoch: 1, central_policy_id: POLICY_ID, central_policy_sha256: H3,
    confirmation_receipt_id: uuid(), confirmed_at: NOW - 1000, expires_at: NOW + 86400000,
    enabled: true, early_adopter: false, rollout_policy_sha256: H3 }, { definition: 'StandingConsent' });
  f.x.db.sqlite.prepare(`INSERT INTO mcs_auto_enrollments(tenant_id,installation_id,device_id,realm_epoch,product,trust_domain,environment,stream_id,
    consent_id,consent_sha256,consent_raw,profile_sha256,profile_raw,local_consent_epoch,central_policy_epoch,state,qualification_id,qualification_sha256,pilot_opt_in,enrollment_revision,expires_at,updated_at)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,1,1,'active',?,?,0,1,NULL,?)`)
    .run('tenant-b', 'inst-b', scopeB.device_id, REALM, 'hermes-mcs', TD, ENV_NAME, STREAM,
      consentB.consent_id, await hashAutoV3('standing-consent', consentB), canonicalAuto(consentB, { definition: 'StandingConsent' }),
      PROFILE.profile_sha256, canonicalAuto(PROFILE, { definition: 'Profile' }), uuid(), H3, NOW);
  // 新Release出現: 第2publicationを登録(rollout束縛の旧publicationとは別物)
  const PUB2 = uuid(), REL2 = 'a'.repeat(64);
  f.x.db.sqlite.prepare(`INSERT INTO mcs_auto_publications(publication_id,product,trust_domain,environment,stream_id,repo_id,tag,tag_oid,source_commit,
    request_id,request_hash,publisher_policy_sha256,publisher_identity,acceptance_sha256,phase,revision,fencing_token,code_seq,
    core_digest,target_digest,asset_set_sha256,github_release_id,lease_expires_at,created_at,updated_at)
    VALUES(?,'hermes-mcs',?,?,?,2,'v2.1.0',?,?,?,?,?,'pub',?,'registered',1,1,3,?,?,?,NULL,?,?,?)`)
    .run(PUB2, TD, ENV_NAME, STREAM, 'b'.repeat(40), COMMIT, uuid(), H3, H3, H3, REL2, H3, H3, NOW + 60000, NOW, NOW);
  // selectはcohort増・新Release後も固定assignment/targetを返す
  const env1 = await selectRelease(selectReq({ consentId: f.consentId }), { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  const offer1 = await offerOf(env1, f.sign);
  assert.equal(offer1.status, 'candidate');
  assert.equal(offer1.selected.rollout.assignment_id, ASSIGNMENT_ID);
  assert.equal(offer1.selected.rollout.rollout_id, ROLLOUT_ID);
  assert.equal(offer1.selected.release.release_id, f.releaseId);
  assert.equal(offer1.selected.publication_id, PUB_ID);
  // start→grant発行(第1attempt reserved)
  const req1 = f.startReq();
  const envG = await startRelease(req1, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  await grantOf(envG, f.sign);
  // 二重START: 別request_id/operation_idの同一attempt要求はATTEMPT_CONSUMED
  const req2 = f.startReq({ request_id: uuid(), request_nonce: H3, operation_id: uuid() });
  await assert.rejects(() => startRelease(req2, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign }),
    e => e.status === 409 && e.code === 'ATTEMPT_CONSUMED');
  // 固定assignment/targetと単一operation/attempt/requestを確認
  const asg = f.x.db.sqlite.prepare('SELECT * FROM mcs_rollout_assignments WHERE assignment_id=?').get(ASSIGNMENT_ID);
  assert.equal(asg.target_release_id, f.releaseId);
  assert.equal(asg.status, 'in_progress');
  assert.equal(asg.current_operation_id, req1.operation_id);
  assert.equal(f.x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_operations WHERE device_id=?').get(DEVICE).c, 1);
  assert.equal(f.x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_attempts WHERE device_id=?').get(DEVICE).c, 1);
  assert.equal(f.x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_start_requests WHERE device_id=?').get(DEVICE).c, 1);
});

// AT093/AT094共通: 同commitを別tag/再圧縮artifactで再配布した第2 publication
// 一式を正規登録形でseedする。code_seq/tag/tag_oid/artifact/release_idは
// 第1版と全て異なるがsource_commitは同一。第1rolloutはcompletedへ退避し、
// 第2release向けのactive rollout+assignment+waveを発行済み状態にする。
async function seedRepublish(x, sign, { core, pubId = uuid(), rolloutId = uuid(),
  assignmentId = uuid(), cohortId = uuid() } = {}) {
  const releaseId = await hashReleaseCore(core);
  const codeSeq = core.code_seq;
  const tag = 'v2.0.1', tagOid = '3'.repeat(40);
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_publications(publication_id,product,trust_domain,environment,stream_id,repo_id,tag,tag_oid,source_commit,
    request_id,request_hash,publisher_policy_sha256,publisher_identity,acceptance_sha256,phase,revision,fencing_token,code_seq,
    core_digest,target_digest,asset_set_sha256,github_release_id,lease_expires_at,created_at,updated_at)
    VALUES(?,'hermes-mcs',?,?,?,1,'v2.0.1',?,?,?,?,?,'pub',?,'registered',1,1,${codeSeq},?,?,?,NULL,?,?,?)`)
    .run(pubId, TD, ENV_NAME, STREAM, tagOid, COMMIT, uuid(), H3, H3, H3, releaseId, H3, H3, NOW + 60000, NOW, NOW);
  const release = { release_id: releaseId, code_seq: codeSeq, source_commit: COMMIT,
    artifact_sha256: core.artifact.sha256, artifact_size: core.artifact.size };
  const record = validateAutoValue({
    schema_version: 'mcs.publication-record.v3', publication_id: pubId,
    source: { repository_id: 1, repository_owner_id: 1, tag, tag_oid: COMMIT, commit: COMMIT, main_snapshot_sha: COMMIT },
    release, github_release_id: 2,
    assets: [1, 2, 3, 4, 5].map(i => ({ asset_id: i, name: `asset-${i}.bin`, size: 10 + i, sha256: i.toString(16).padStart(64, '0') })),
    github_release_proof_sha256: PROOF, acceptance_sha256: H3, asset_set_sha256: H3,
    immutable: true, registered_at: NOW - 1000, last_github_observed_at: NOW - 1000, suspended: false,
  }, { definition: 'PublicationRecord' });
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_publication_records(publication_id,repo_id,github_release_id,record_raw,record_sha256,registered_at,suspend_epoch)
    VALUES(?,1,2,?,?,?,0)`).run(pubId, canonicalAuto(record, { definition: 'PublicationRecord' }), await digest(canonical(record)), NOW);
  const payload = { schema_version: 'mcs.compatibility.v3', scope: PRODUCT_SCOPE, target: release, profile: PROFILE,
    bases: [{ base_release_id: '6'.repeat(64), base_commit: '5'.repeat(40), base_schema: 1, base_profile_sha256: PROFILE.profile_sha256,
      config_contract_sha256: H2, data_contract_sha256: H3, control_closure_sha256: PROFILE.control_closure_sha256 }],
    target_schema: 1, allowed_class: 'code-only-compatible',
    config_contract_sha256: H2, data_contract_sha256: H3, classification_evidence_sha256: H2,
    db_migration: false, runtime_change: false, configuration_change: false, authorization_expansion: false, issued_at: NOW - 1000 };
  const envelope = await signAutoPayload(payload, { purpose: 'mcs-auto-compatibility-v3', ...sign, now: NOW });
  const compatSha = await hashAutoV3('compatibility', payload);
  const manifestDigest = await hashReleaseManifest(ATTESTATION);
  for (const [name, text] of [
    ['release-core.json', canonical(core)],
    ['release-attestation.initial.json', canonical(ATTESTATION)],
    ['compatibility.json', canonical([envelope])],
  ]) {
    const bytes = new TextEncoder().encode(text);
    x.db.sqlite.prepare('INSERT INTO mcs_auto_publication_assets(publication_id,asset_name,object_sha256,size,bytes) VALUES(?,?,?,?,?)')
      .run(pubId, name, await digest(bytes), bytes.length, text);
  }
  x.db.sqlite.prepare(`UPDATE mcs_rollouts SET status='completed' WHERE rollout_id=?`).run(ROLLOUT_ID);
  x.db.sqlite.prepare(`INSERT INTO mcs_rollouts(rollout_id,product,trust_domain,environment,stream_id,publication_id,target_release_id,
    rollout_policy_id,rollout_policy_revision,rollout_policy_sha256,cohort_id,cohort_sha256,cohort_sealed,cohort_size,current_stage,status,
    revision,authorization_epoch,allocation_epoch,health_revision,freeze_at,pause_reason,requires_manual_advance,created_at,updated_at)
    VALUES(?,'hermes-mcs',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(rolloutId, TD, ENV_NAME, STREAM, pubId, releaseId, POLICY_ID, 1, x.policySha, cohortId, H3, 1, 1,
      'self', 'active', 1, 1, 1, 1, NOW, null, 0, NOW, NOW);
  x.db.sqlite.prepare(`INSERT INTO mcs_rollout_assignments(assignment_id,rollout_id,tenant_id,installation_id,device_id,
    product,trust_domain,environment,stream_id,target_release_id,profile_sha256,assigned_stage,wave_index,cohort_sha256,
    rollout_policy_sha256,allocation_epoch,assigned_at,start_by,status,current_operation_id)
    VALUES(?,?,?,?,?,'hermes-mcs',?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(assignmentId, rolloutId, TENANT, INSTALL, DEVICE, TD, ENV_NAME, STREAM, releaseId, PROFILE.profile_sha256,
      'self', 1, H3, x.policySha, 1, NOW, null, 'assigned', null);
  x.db.sqlite.prepare('INSERT INTO mcs_rollout_waves(rollout_id,stage,wave_index,member_set_sha256,state,revision,soak_until) VALUES(?,?,?,?,?,1,NULL)')
    .run(rolloutId, 'self', 1, H3, 'active');
  const binding = { rollout_id: rolloutId, assignment_id: assignmentId, policy_sha256: x.policySha,
    cohort_sha256: H3, allocation_epoch: 1, authorization_epoch: 1, stage: 'self', wave_index: 1 };
  const preflight = { schema_version: 'mcs.prepared-public.v3', local_preflight_id: uuid(), local_backup_evidence_id: uuid(),
    current_release: refFor(2), target_release: release, profile_sha256: PROFILE.profile_sha256,
    control_closure_sha256: PROFILE.control_closure_sha256, config_contract_sha256: H2, data_contract_sha256: H3,
    installed_schema: 1, prepare_nonce: H2, execution_revision: 1, runtime_generation: 1, boot_id: H3,
    resources_verified: true, observed_at: NOW - 1000, rollout: binding };
  const preflightSha = await hashAutoV3('prepared-public', preflight);
  return { pubId, releaseId, release, rolloutId, assignmentId, compatSha, manifestDigest, binding, preflight, preflightSha };
}

// AT094: 同commitを別tag/再圧縮artifactで再配布しても、attempt_keyは
// scope+source_commit+profile+契約hashにのみ束縛されtag/artifact/release_id
// 差では変わらない。第1attemptがverifiedでconsumed終端した後、第2release
// 向けの正規start要求は同一attempt_keyでATTEMPT_CONSUMEDとなり、
// 消費済み枠は復活しない(新operation/request/slot/assignment進行なし)。
test('AT094: 同commit別tag/再圧縮の再配布はattempt_key一致で消費済枠を復活させない', async t => {
  const { f, req, grant } = await startedOp(t);
  // 第1attemptをverified outcomeでconsumed終端化
  await resultRelease(outcomeReq(req.operation_id, grant), { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign });
  assert.equal(f.x.db.sqlite.prepare('SELECT state FROM mcs_auto_attempts WHERE operation_id=?').get(req.operation_id).state, 'consumed');
  // 同commit・別tag・再圧縮artifactの第2publication+rolloutを正規登録形でseed
  const core2 = { ...CORE, code_seq: 3, artifact: { sha256: '2'.repeat(64), size: 8192 } };
  const r2 = await seedRepublish(f.x, f.sign, { core: core2 });
  assert.equal(core2.commit, COMMIT);
  assert.notEqual(r2.releaseId, f.releaseId);
  assert.notEqual(r2.pubId, PUB_ID);
  // attempt_keyはtag/code_seq/artifact/release_idを含まずsource_commitへ束縛
  const expectedKey = await hashAutoV3('automatic-attempt', { scope: SCOPE, source_target_commit: COMMIT,
    profile_sha256: PROFILE.profile_sha256, config_contract_sha256: H2, data_contract_sha256: H3 });
  assert.equal(expectedKey, f.attemptKey);
  assert.equal(grant.attempt_key, expectedKey);
  // 第2release向けの正規StartRequest: publication/preflight/bindingは第2版、
  // attempt_keyは第1attemptと一致 → 消費済枠で拒否
  const req2 = f.startReq({ request_id: uuid(), request_nonce: H3, operation_id: uuid(), publication_id: r2.pubId,
    manifest_digest: r2.manifestDigest, compatibility_sha256: r2.compatSha,
    preflight: r2.preflight, preflight_sha256: r2.preflightSha, attempt_key: expectedKey, rollout: r2.binding });
  await assert.rejects(() => startRelease(req2, { repo: f.x.repo, s: S, auth: auth(uuid()), now: NOW, signing: f.sign }),
    e => e.status === 409 && e.code === 'ATTEMPT_CONSUMED');
  // 消費済枠は復活しない: attempt行はconsumedのまま1件、新規op/request/slotなし
  const attempts = f.x.db.sqlite.prepare('SELECT * FROM mcs_auto_attempts WHERE device_id=?').all(DEVICE);
  assert.equal(attempts.length, 1);
  assert.equal(attempts[0].state, 'consumed');
  assert.equal(attempts[0].attempt_key, expectedKey);
  assert.equal(attempts[0].operation_id, req.operation_id);
  assert.equal(f.x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_operations WHERE device_id=?').get(DEVICE).c, 1);
  assert.equal(f.x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_start_requests WHERE device_id=?').get(DEVICE).c, 1);
  assert.equal(f.x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_tenant_slots WHERE holder_operation_id=?').get(req2.operation_id).c, 0);
  // 第2rollout側も未着手のまま(assignment issued→assigned、op/request無し)
  assert.equal(f.x.db.sqlite.prepare('SELECT status FROM mcs_rollout_assignments WHERE assignment_id=?').get(r2.assignmentId).status, 'assigned');
});
