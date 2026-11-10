import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fleetDatabase, NOW, KEY, fleetEnv } from './support.js';
import { digest } from '../src/security.js';
import { encryptKey, bytes } from '../fleet/crypto.js';
import { canonical } from '../fleet/support/contracts.js';
import { AutoRepository } from '../fleet/releases/auto/repository.js';
import { selectRelease, metadataRelease, startRelease } from '../fleet/releases/auto/releases.js';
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
    pins: [{ kid, purposes: ['mcs-auto-offer-v3', 'mcs-auto-compatibility-v3', 'mcs-auto-grant-v3', 'mcs-auto-ack-v3'], spki: b64u(spki), not_before: 0, expires_at: 4102444800000 }] };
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
    '0023_mcs_auto_policy_admin.sql', '0025_mcs_auto_publication_request.sql', '0026_mcs_auto_rollout_create.sql',
    '0027_mcs_auto_publication_finalize.sql', '0028_mcs_auto_select_requests.sql']) db.sqlite.exec(sql(m));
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

async function seedPublication(x, releaseId) {
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_publications(publication_id,product,trust_domain,environment,stream_id,repo_id,tag,tag_oid,source_commit,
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
  x.db.sqlite.prepare(`INSERT INTO mcs_auto_publication_records(publication_id,repo_id,github_release_id,record_raw,record_sha256,registered_at,suspend_epoch)
    VALUES(?,1,1,?,?,?,0)`).run(PUB_ID, canonicalAuto(record, { definition: 'PublicationRecord' }), await digest(canonical(record)), NOW);
  return { release, record };
}

async function seedAssets(x, sign, { attestation = ATTESTATION, compatPayloads = null } = {}) {
  const releaseId = x.db.sqlite.prepare('SELECT core_digest FROM mcs_auto_publications WHERE publication_id=?').get(PUB_ID).core_digest;
  const release = { release_id: releaseId, code_seq: 2, source_commit: COMMIT, artifact_sha256: CORE.artifact.sha256, artifact_size: CORE.artifact.size };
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
    ['release-core.json', canonical(CORE)],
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

async function offerOf(envelope, sign) {
  return verifyAutoEnvelope(envelope, { purpose: 'mcs-auto-offer-v3', pins: sign.pins, now: NOW, expected: { schema_version: 'mcs.offer.v3' } });
}

async function fullFixture(t, { consent = {}, rollout = {}, assignment = {}, assets = {} } = {}) {
  const x = setup(t); await seedCredential(x);
  const sign = await signing();
  const { sha: policySha } = await seedPolicy(x);
  x.policySha = policySha;
  const { consentId } = await seedConsent(x, consent);
  const releaseId = await hashReleaseCore(CORE);
  const { release } = await seedPublication(x, releaseId);
  await seedAssets(x, sign, assets);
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
