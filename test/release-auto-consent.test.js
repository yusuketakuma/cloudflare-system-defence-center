import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fleetDatabase, NOW, KEY, fleetEnv, fleetRequest } from './support.js';
import { digest } from '../src/security.js';
import { encryptKey, bytes } from '../fleet/crypto.js';
import { canonical } from '../fleet/support/contracts.js';
import { AutoRepository } from '../fleet/releases/auto/repository.js';
import { proposeEnrollment, issueConsentPreview, confirmConsent, revokeConsent } from '../fleet/releases/auto/consent.js';
import { hashAutoV3 } from '../fleet/releases/auto/contracts.js';
import { createSupportBroker } from '../fleet/support/broker.js';

const sql = n => readFileSync(new URL('../fleet/migrations/' + n, import.meta.url), 'utf8');
const H = 'a'.repeat(64);
const TENANT = 'self', INSTALL = 'self', ENV_NAME = 'synthetic', STREAM = 'st', REALM = 'realm-1';
const DEVICE = crypto.randomUUID(), KEY_ID = crypto.randomUUID();
const S = { tenant: TENANT, installation: INSTALL, environment: ENV_NAME, stream: STREAM };
const SCOPE = { product: 'hermes-mcs', tenant: TENANT, installation: INSTALL, device_id: DEVICE, realm_epoch: REALM, environment: ENV_NAME, stream_id: STREAM };
const PROFILE = { profile_id: 'auto-mini', profile_sha256: H, runtime_mode: 'standalone', os: 'macos', cpu: 'arm64', python: [3, 14], control_closure_sha256: H };
const uuid = () => crypto.randomUUID();
const b64u = b => btoa(String.fromCharCode(...b)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const decodePayload = env => JSON.parse(Buffer.from(env.payload.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - env.payload.length % 4) % 4), 'base64').toString('utf8'));

async function signing() {
  const pair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const kid = await digest(spki);
  return { kid, privateJwk: await crypto.subtle.exportKey('jwk', pair.privateKey),
    pins: [{ kid, purposes: ['mcs-auto-consent-preview-v3', 'mcs-auto-consent-receipt-v3'], spki: b64u(spki), not_before: 0, expires_at: 4102444800000 }] };
}

function setup(t) {
  const db = fleetDatabase(); t.after(() => db.close());
  for (const m of ['0018_releases.sql', '0019_release_apply.sql', '0020_mcs_auto_foundation.sql', '0021_mcs_auto_rollout.sql', '0022_mcs_auto_enrollment_profile.sql']) db.sqlite.exec(sql(m));
  const env = fleetEnv(db), repo = new AutoRepository(db, () => NOW, { tenant: TENANT });
  db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,?,'synthetic','Synthetic','active',?)")
    .run(TENANT, DEVICE, INSTALL, NOW);
  // auto routeはenabled()でREALM_EPOCH必須のため、admin proposeのrealm束縛
  // (env.REALM_EPOCH)とtenantRealmGuardが成立するようrealmを初期化する
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(REALM);
  return { db, env, repo };
}

async function seedCredential(x, realm = REALM) {
  const ciphertext = await encryptKey(x.env, { tenant: TENANT, environment: ENV_NAME }, DEVICE, KEY_ID, KEY);
  x.db.sqlite.prepare(`INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch)
    VALUES(?,?,?,1,'active',?,?,?,?,?)`).run(TENANT, DEVICE, KEY_ID, ciphertext, x.env.KEK_ID, await digest(bytes(KEY)), NOW, realm);
}

let CIPHERTEXT;
function auth(nonce) {
  return { device: DEVICE, key: KEY_ID, epoch: 1, credential: { ciphertext: CIPHERTEXT, realm_epoch: REALM }, signedAt: NOW, nonce, requestHash: H, allowed: "d.state='active' AND c.status='active'" };
}

const STAGES = ['self', 'pilot', 'pct10', 'pct50', 'general']
  .map((stage, i) => ({ stage, cumulative_basis_points: [0, 0, 1000, 5000, 10000][i], soak_ms: 3600000, min_new_verified: 0, requires_manual_advance: i < 4 }));

async function seedPolicy(t, { expires = NOW + 86400000 } = {}) {
  const policy = {
    schema_version: 'mcs.rollout-policy.v3', policy_id: uuid(), policy_revision: 1,
    product_scope: { product: 'hermes-mcs', environment: ENV_NAME, trust_domain: 'td', stream_id: STREAM },
    promotion_mode: 'manual', start_self_on_registration: false, stages: STAGES,
    max_parallel_devices: 2, max_parallel_per_tenant: 1, health_interval_ms: 60000, max_health_gap_ms: 120000,
    max_health_observation_age_ms: 30000, assignment_wait_ms: 3600000, max_tenants: 10, max_devices: 100, max_profiles: 2,
    rank_key_id: 'rank-key-1', issued_at: NOW - 1000, expires_at: expires,
    max_wave_tenants: 2, wave_soak_ms: 3600000, tenant_canary_soak_ms: 3600000,
  };
  const sha = await hashAutoV3('rollout-policy', policy);
  t.db.sqlite.prepare(`INSERT INTO mcs_auto_policy_versions(policy_id,policy_revision,policy_raw,policy_sha256,approved_actor_ref,approval_receipt_sha256,valid_from,valid_until,active)
    VALUES(?,1,?,?,?,?,?,NULL,1)`).run(policy.policy_id, canonical(policy), sha, H, H, NOW - 1);
  return { policy, sha };
}

function seedEnrollment(t, { revision = 1, state = 'pending', device = DEVICE } = {}) {
  t.db.sqlite.prepare(`INSERT INTO mcs_auto_enrollments(tenant_id,installation_id,device_id,realm_epoch,product,trust_domain,environment,stream_id,
    consent_id,consent_sha256,consent_raw,profile_sha256,profile_raw,local_consent_epoch,central_policy_epoch,state,qualification_id,qualification_sha256,pilot_opt_in,enrollment_revision,expires_at,updated_at)
    VALUES(?,?,?,?,'hermes-mcs','td',?,?,NULL,NULL,NULL,?,?,1,1,?,NULL,NULL,0,?,NULL,?)`)
    .run(TENANT, INSTALL, device, REALM, ENV_NAME, STREAM, PROFILE.profile_sha256, canonical(PROFILE), state, revision, NOW);
}

function proposalBody({ policy, sha, revision = 1, consentExpires = NOW + 86400000, scope = SCOPE } = {}) {
  return {
    schema_version: 'mcs.enrollment-proposal-request.v3', request_id: uuid(), request_nonce: H,
    proposal_id: uuid(), scope, profile_sha256: PROFILE.profile_sha256,
    rollout_policy_id: policy.policy_id, rollout_policy_sha256: sha,
    expected_enrollment_revision: revision, timezone: 'Asia/Tokyo',
    windows: [{ weekday: 0, start_minute: 120, end_minute: 240 }],
    max_prepare_seconds: 60, max_prepare_attempts_24h: 2, max_prepare_seconds_24h: 120,
    early_adopter: false, consent_expires_at: consentExpires,
  };
}

const admin = { issuer: 'https://synthetic.cloudflareaccess.com', subject: 'tenant-admin-1', expiresAt: NOW + 60000, csrfExpiresAt: NOW + 60000 };

async function propose(t, { policy, sha, revision = 1, consentExpires, scope, env, subject = 'tenant-admin-1' } = {}) {
  const body = proposalBody({ policy, sha, revision, consentExpires, scope });
  t.db.sqlite.prepare("INSERT OR IGNORE INTO admin_memberships VALUES(?,?,'tenant-admin-1','operator_owner',1)").run(TENANT, admin.issuer);
  if (subject !== 'tenant-admin-1')
    t.db.sqlite.prepare("INSERT OR IGNORE INTO admin_memberships VALUES(?,?,?, 'tenant_admin',1)").run(TENANT, admin.issuer, subject);
  const receipt = await proposeEnrollment(body, { repo: t.repo, s: S, admin: { ...admin, subject }, now: NOW, env: env ?? { ...t.env, REALM_EPOCH: REALM } });
  return { body, receipt };
}

async function getPreview(t, pbody, overrides = {}) {
  const req = { schema_version: 'mcs.consent-preview-request.v3', request_id: uuid(), request_nonce: H,
    scope: SCOPE, profile_sha256: PROFILE.profile_sha256, central_proposal_id: pbody.proposal_id, ...overrides };
  const env = await issueConsentPreview(req, { repo: t.repo, s: S, auth: auth(uuid()), now: NOW, signing: await signing() });
  const preview = decodePayload(env);
  return { env, preview, previewSha: await hashAutoV3('consent-preview', preview) };
}

function consentFrom(preview, overrides = {}) {
  return {
    schema_version: 'mcs.standing-consent.v3', consent_id: uuid(), scope: SCOPE, profile: PROFILE,
    allowed_class: 'code-only-compatible', timezone: preview.timezone, windows: preview.windows,
    max_prepare_seconds: preview.max_prepare_seconds, max_prepare_count_24h: preview.max_prepare_attempts_24h,
    max_prepare_seconds_24h: preview.max_prepare_seconds_24h, local_consent_epoch: preview.local_consent_epoch,
    policy_epoch: preview.policy_epoch, central_policy_id: preview.central_policy_id,
    central_policy_sha256: preview.central_policy_sha256, confirmation_receipt_id: uuid(),
    confirmed_at: NOW, expires_at: NOW + 86400000, enabled: true, early_adopter: false,
    rollout_policy_sha256: preview.rollout_policy_sha256, ...overrides,
  };
}

test('consent flow: propose→preview→confirm→revoke が一連で成功する', async t => {
  const x = setup(t); await seedCredential(x);
  const { policy, sha } = await seedPolicy(x); seedEnrollment(x);
  CIPHERTEXT = x.db.sqlite.prepare('SELECT ciphertext FROM device_credentials').get().ciphertext;
  const sign = await signing();
  const { body: pbody, receipt: preceipt } = await propose(x, { policy, sha });
  assert.equal(preceipt.enrollment_revision, 2);
  assert.equal(preceipt.proposal_sha256.length, 64);
  const { env: previewEnv, preview, previewSha } = await getPreview(x, pbody);
  assert.equal(previewEnv.purpose, 'mcs-auto-consent-preview-v3');
  const consent = consentFrom(preview);
  const confirmReq = { schema_version: 'mcs.consent-confirm-request.v3', request_id: uuid(), request_nonce: H,
    preview_id: preview.preview_id, preview_sha256: previewSha, consent };
  const confirmEnv = await confirmConsent(confirmReq, { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  assert.equal(confirmEnv.purpose, 'mcs-auto-consent-receipt-v3');
  const row = x.db.sqlite.prepare('SELECT state,consent_id,enrollment_revision FROM mcs_auto_enrollments').get();
  assert.equal(row.state, 'active'); assert.equal(row.consent_id, consent.consent_id); assert.equal(row.enrollment_revision, 2);
  const revokeReq = { schema_version: 'mcs.consent-revoke-request.v3', request_id: uuid(), request_nonce: H,
    scope: SCOPE, consent_id: consent.consent_id, previous_local_consent_epoch: 1, new_local_consent_epoch: 2,
    local_revocation_receipt_id: uuid(), observed_at: NOW };
  const revokeEnv = await revokeConsent(revokeReq, { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  assert.equal(revokeEnv.purpose, 'mcs-auto-consent-receipt-v3');
  assert.equal(x.db.sqlite.prepare('SELECT state,local_consent_epoch FROM mcs_auto_enrollments').get().state, 'revoked');
});

test('consent negatives: revision競合・scope違い・preview期限・consent不一致・revoke epoch違いを拒否', async t => {
  const x = setup(t); await seedCredential(x);
  const { policy, sha } = await seedPolicy(x); seedEnrollment(x);
  CIPHERTEXT = x.db.sqlite.prepare('SELECT ciphertext FROM device_credentials').get().ciphertext;
  const sign = await signing();
  await assert.rejects(propose(x, { policy, sha, revision: 99 }), e => e.status === 409);
  const { body: pbody } = await propose(x, { policy, sha });
  await assert.rejects(issueConsentPreview(
    { schema_version: 'mcs.consent-preview-request.v3', request_id: uuid(), request_nonce: H,
      scope: { ...SCOPE, tenant: 'other' }, profile_sha256: PROFILE.profile_sha256, central_proposal_id: pbody.proposal_id },
    { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign }), e => e.status === 403);
  const { preview, previewSha } = await getPreview(x, pbody);
  const baseConsent = consentFrom(preview);
  await assert.rejects(confirmConsent(
    { schema_version: 'mcs.consent-confirm-request.v3', request_id: uuid(), request_nonce: H,
      preview_id: preview.preview_id, preview_sha256: previewSha,
      consent: consentFrom(preview, { windows: [{ weekday: 1, start_minute: 0, end_minute: 60 }] }) },
    { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign }), e => e.status === 409);
  await assert.rejects(confirmConsent(
    { schema_version: 'mcs.consent-confirm-request.v3', request_id: uuid(), request_nonce: H,
      preview_id: preview.preview_id, preview_sha256: previewSha, consent: baseConsent },
    { repo: x.repo, s: S, auth: auth(uuid()), now: NOW + 300001, signing: sign }), e => e.status === 409);
  await confirmConsent(
    { schema_version: 'mcs.consent-confirm-request.v3', request_id: uuid(), request_nonce: H,
      preview_id: preview.preview_id, preview_sha256: previewSha, consent: baseConsent },
    { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  await assert.rejects(revokeConsent(
    { schema_version: 'mcs.consent-revoke-request.v3', request_id: uuid(), request_nonce: H,
      scope: SCOPE, consent_id: baseConsent.consent_id, previous_local_consent_epoch: 1, new_local_consent_epoch: 3,
      local_revocation_receipt_id: uuid(), observed_at: NOW },
    { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign }), e => e.status === 409);
});

test('consent R1-R4/R6: stale policy・receipt TTL・replay hash・confirm/revoke世代raceを検証', async t => {
  const x = setup(t); await seedCredential(x);
  const { policy, sha } = await seedPolicy(x); seedEnrollment(x);
  CIPHERTEXT = x.db.sqlite.prepare('SELECT ciphertext FROM device_credentials').get().ciphertext;
  const sign = await signing();
  const { body: pbody } = await propose(x, { policy, sha });
  const { preview, previewSha } = await getPreview(x, pbody);
  const consent = consentFrom(preview);
  const confirmReq = () => ({ schema_version: 'mcs.consent-confirm-request.v3', request_id: uuid(), request_nonce: H,
    preview_id: preview.preview_id, preview_sha256: previewSha, consent });
  const opts = () => ({ repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  // R1: preview後にactive policyを失効させるとconfirmはPOLICY_STALEで拒否
  x.db.sqlite.prepare('UPDATE mcs_auto_policy_versions SET active=0').run();
  await assert.rejects(confirmConsent(confirmReq(), opts()), e => e.status === 409);
  x.db.sqlite.prepare('UPDATE mcs_auto_policy_versions SET active=1').run();
  // R2系: commit直前にenrollment_revisionが進むとguardが拒否しreceiptを残さない
  const rev = x.db.sqlite.prepare('SELECT enrollment_revision FROM mcs_auto_enrollments').get().enrollment_revision;
  const origBatch = x.db.batch.bind(x.db);
  x.db.batch = async stmts => {
    x.db.sqlite.prepare('UPDATE mcs_auto_enrollments SET enrollment_revision=enrollment_revision+1').run();
    try { return await origBatch(stmts); }
    finally { x.db.sqlite.prepare('UPDATE mcs_auto_enrollments SET enrollment_revision=?').run(rev); }
  };
  const raced = confirmReq();
  await assert.rejects(confirmConsent(raced, opts()), e => e.status === 409);
  x.db.batch = origBatch;
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) c FROM mcs_auto_enrollment_receipts WHERE kind='confirm'").get().c, 0);
  assert.equal(x.db.sqlite.prepare('SELECT state FROM mcs_auto_enrollments').get().state, 'pending');
  // 正常confirm: R3 receipt期限は300秒上限(consent本体の24hより十分短い)
  const confirmEnv = await confirmConsent(confirmReq(), opts());
  const receipt = decodePayload(confirmEnv);
  assert.ok(receipt.expires_at - receipt.issued_at <= 300000);
  assert.ok(receipt.expires_at - receipt.issued_at > 0);
  // R4: 同一request_idでbodyが違うreplayはCONFIRM_CONFLICT
  const conflictReq = { ...confirmReq(), request_id: receipt.request_id, consent: { ...consent, consent_id: uuid() } };
  await assert.rejects(confirmConsent(conflictReq, opts()), e => e.status === 409);
  // R6: revokeのcommit直前にenrollment_revisionが進むとguardが拒否しreceipt/stateを残さない
  const revokeReq = { schema_version: 'mcs.consent-revoke-request.v3', request_id: uuid(), request_nonce: H,
    scope: SCOPE, consent_id: consent.consent_id, previous_local_consent_epoch: 1, new_local_consent_epoch: 2,
    local_revocation_receipt_id: uuid(), observed_at: NOW };
  const rev2 = x.db.sqlite.prepare('SELECT enrollment_revision FROM mcs_auto_enrollments').get().enrollment_revision;
  x.db.batch = async stmts => {
    x.db.sqlite.prepare('UPDATE mcs_auto_enrollments SET enrollment_revision=enrollment_revision+1').run();
    try { return await origBatch(stmts); }
    finally { x.db.sqlite.prepare('UPDATE mcs_auto_enrollments SET enrollment_revision=?').run(rev2); }
  };
  await assert.rejects(revokeConsent(revokeReq, { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign }), e => e.status === 409);
  x.db.batch = origBatch;
  assert.equal(x.db.sqlite.prepare('SELECT state FROM mcs_auto_enrollments').get().state, 'active');
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) c FROM mcs_auto_enrollment_receipts WHERE kind='revoke'").get().c, 0);
});

// AT150: preview発行後に再proposal(enrollment_revision前進)があった場合、
// 古いpreviewでのconfirmはPROPOSAL_STALEで拒否される。previewが参照する
// proposalのexpected_enrollment_revision+1と現在revisionの不一致を確認。
// windows/profile変更はCONSENT_MISMATCH(既存negatives試験)で別途拒否。
test('AT150: preview後の再proposalで古いpreviewのconfirmを拒否する', async t => {
  const x = setup(t); await seedCredential(x);
  const { policy, sha } = await seedPolicy(x); seedEnrollment(x);
  CIPHERTEXT = x.db.sqlite.prepare('SELECT ciphertext FROM device_credentials').get().ciphertext;
  const sign = await signing();
  const { body: pbody1 } = await propose(x, { policy, sha });        // revision 1→2
  const { preview: preview1, previewSha: sha1 } = await getPreview(x, pbody1);
  const confirmFor = (preview, previewSha) => ({ schema_version: 'mcs.consent-confirm-request.v3', request_id: uuid(), request_nonce: H,
    preview_id: preview.preview_id, preview_sha256: previewSha, consent: consentFrom(preview) });
  const opts = () => ({ repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign });
  // preview後に同scopeへ再proposal → enrollment_revision 2→3、preview1のproposalは陳腐化
  const { body: pbody2 } = await propose(x, { policy, sha, revision: 2 });
  await assert.rejects(confirmConsent(confirmFor(preview1, sha1), opts()), e => e.status === 409);
  // confirm receiptは残らずenrollmentはpendingのまま
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) c FROM mcs_auto_enrollment_receipts WHERE kind='confirm'").get().c, 0);
  assert.equal(x.db.sqlite.prepare('SELECT state FROM mcs_auto_enrollments').get().state, 'pending');
  // 新proposalのpreviewならconfirm可能(古いpreviewだけが拒否される)
  const { preview: preview2, previewSha: sha2 } = await getPreview(x, pbody2);
  await confirmConsent(confirmFor(preview2, sha2), opts());
  assert.equal(x.db.sqlite.prepare('SELECT state FROM mcs_auto_enrollments').get().state, 'active');
});

test('broker: flag OFFは404、ONで署名device requestがpreview発行まで到達する', async t => {
  const x = setup(t); await seedCredential(x);
  CIPHERTEXT = x.db.sqlite.prepare('SELECT ciphertext FROM device_credentials').get().ciphertext;
  const { policy, sha } = await seedPolicy(x); seedEnrollment(x);
  const { body: pbody } = await propose(x, { policy, sha });
  const sign = await signing();
  x.db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(REALM);
  const env = { ...x.env, SUPPORT_HOST: 'support.invalid', SUPPORT_ENABLED: 'true', RELEASE_ENABLED: 'true',
    REALM_EPOCH: REALM,
    MCS_AUTO_ENABLED: 'true', MCS_AUTO_ENROLLMENT_ENABLED: 'true',
    MCS_AUTO_SIGNING_KID: sign.kid, MCS_AUTO_PRIVATE_KEY: JSON.stringify(sign.privateJwk), MCS_AUTO_PINNED_KEYS: JSON.stringify(sign.pins) };
  const broker = createSupportBroker(() => NOW);
  const ident = { device_id: DEVICE, key_id: KEY_ID };
  const previewReq = { schema_version: 'mcs.consent-preview-request.v3', request_id: uuid(), request_nonce: H,
    scope: SCOPE, profile_sha256: PROFILE.profile_sha256, central_proposal_id: pbody.proposal_id };
  const off = await broker.fetch(await fleetRequest('/v3/mcs/releases/consent-preview', previewReq, ident, { now: NOW, host: 'support.invalid' }), { ...env, MCS_AUTO_ENABLED: 'false' });
  assert.equal(off.status, 404);
  const res = await broker.fetch(await fleetRequest('/v3/mcs/releases/consent-preview', previewReq, ident, { now: NOW, host: 'support.invalid' }), env);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.purpose, 'mcs-auto-consent-preview-v3');
  assert.ok(data.preview_id === undefined); // envelopeはpayload内にpreviewを持つ
});

// CEN03/R19: v3 routeは既存SUPPORT_ENABLED/RELEASE_ENABLED/REALM_EPOCHと
test('broker: 必須flag OFF/未設定・realm quarantineをcommit前に拒否する', async t => {
  const x = setup(t); await seedCredential(x);
  CIPHERTEXT = x.db.sqlite.prepare('SELECT ciphertext FROM device_credentials').get().ciphertext;
  const { policy, sha } = await seedPolicy(x); seedEnrollment(x);
  const { body: pbody } = await propose(x, { policy, sha });
  const sign = await signing();
  x.db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(REALM);
  const env = { ...x.env, SUPPORT_HOST: 'support.invalid', SUPPORT_ENABLED: 'true', RELEASE_ENABLED: 'true',
    REALM_EPOCH: REALM,
    MCS_AUTO_ENABLED: 'true', MCS_AUTO_ENROLLMENT_ENABLED: 'true',
    MCS_AUTO_SIGNING_KID: sign.kid, MCS_AUTO_PRIVATE_KEY: JSON.stringify(sign.privateJwk), MCS_AUTO_PINNED_KEYS: JSON.stringify(sign.pins) };
  const broker = createSupportBroker(() => NOW);
  const ident = { device_id: DEVICE, key_id: KEY_ID };
  const previewReq = { schema_version: 'mcs.consent-preview-request.v3', request_id: uuid(), request_nonce: H,
    scope: SCOPE, profile_sha256: PROFILE.profile_sha256, central_proposal_id: pbody.proposal_id };
  const hit = async e => broker.fetch(await fleetRequest('/v3/mcs/releases/consent-preview', previewReq, ident, { now: NOW, host: 'support.invalid' }), e);
  const receipts = () => x.db.sqlite.prepare("SELECT COUNT(*) c FROM mcs_auto_enrollment_receipts WHERE kind='preview'").get().c;
  const before = receipts();
  // 各必須flagのOFF/未設定はいずれもroute非公開(404)で mutation 前に止まる
  for (const key of ['MCS_AUTO_ENABLED', 'MCS_AUTO_ENROLLMENT_ENABLED', 'SUPPORT_ENABLED', 'RELEASE_ENABLED']) {
    for (const value of ['false', undefined]) {
      const e = { ...env }; if (value === undefined) delete e[key]; else e[key] = value;
      assert.equal((await hit(e)).status, 404, `${key}=${value}`);
    }
  }
  // REALM_EPOCH未設定/不正は設定不備として503
  for (const value of [undefined, 'bad epoch!']) {
    const e = { ...env }; if (value === undefined) delete e.REALM_EPOCH; else e.REALM_EPOCH = value;
    assert.equal((await hit(e)).status, 503, `REALM_EPOCH=${value}`);
  }
  // realm quarantineはdevice scope解決時点で拒否されreceiptは増えない
  x.db.sqlite.prepare('UPDATE realm_settings SET quarantine=1').run();
  assert.equal((await hit(env)).status, 403);
  x.db.sqlite.prepare('UPDATE realm_settings SET quarantine=0').run();
  assert.equal(receipts(), before);
  // 全flag正常なら200
  assert.equal((await hit(env)).status, 200);
});

// R24: 正規承認済みでも別environment/stream/trust_domain向けのpolicyはproposeを拒否する。
test('consent R24: policy product_scopeがscopeと不一致なら提案・同意を保存しない', async t => {
  const x = setup(t); await seedCredential(x);
  seedEnrollment(x);
  for (const product_scope of [
    { product: 'hermes-mcs', environment: 'other-env', trust_domain: 'td', stream_id: STREAM },
    { product: 'hermes-mcs', environment: ENV_NAME, trust_domain: 'td', stream_id: 'other-stream' },
    { product: 'hermes-mcs', environment: ENV_NAME, trust_domain: 'other-td', stream_id: STREAM },
  ]) {
    const { policy, sha } = await seedPolicy(x);
    // policy_rawを差し替えて正規hashを再計算する(構造は有効・scopeのみ不一致)
    const doc = { ...policy, product_scope };
    const docSha = await hashAutoV3('rollout-policy', doc);
    x.db.sqlite.prepare('UPDATE mcs_auto_policy_versions SET policy_raw=?,policy_sha256=?').run(canonical(doc), docSha);
    await assert.rejects(propose(x, { policy: doc, sha: docSha }), e => e.status === 409 && e.code === 'POLICY_SCOPE_MISMATCH');
    assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_enrollment_proposals').get().c, 0);
    assert.equal(x.db.sqlite.prepare('SELECT enrollment_revision FROM mcs_auto_enrollments').get().enrollment_revision, 1);
    x.db.sqlite.prepare('DELETE FROM mcs_auto_policy_versions').run();
  }
  // 正規scopeのpolicyはpositiveを保持
  const { policy, sha } = await seedPolicy(x);
  const { receipt } = await propose(x, { policy, sha });
  assert.equal(receipt.enrollment_revision, 2);
});

// R27: device限定のfleet.manage grantは対象device以外へのproposeを拒否し、
// 入口通過後のgrant失効もcommit guardで拒否する。
test('consent R27: device限定grantの対象外device拒否とcommit時再検査', async t => {
  const x = setup(t); await seedCredential(x);
  const { policy, sha } = await seedPolicy(x);
  const deviceY = crypto.randomUUID();
  const scopeY = { ...SCOPE, device_id: deviceY };
  x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,'self','synthetic','Synthetic Y','suspended',?)")
    .run(deviceY, NOW);
  seedEnrollment(x); seedEnrollment(x, { device: deviceY });
  const subject = 'device-admin-1';
  x.db.sqlite.prepare("INSERT INTO admin_memberships VALUES('self',?,'device-admin-1','tenant_admin',1)").run(admin.issuer);
  x.db.sqlite.prepare("INSERT INTO tenant_contracts(tenant_id,created_at,updated_at) VALUES('self',?,?)").run(NOW, NOW);
  x.db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(REALM);
  const grantEnv = { ...x.env, REALM_EPOCH: REALM };
  const grant = (device, revoked = null) => x.db.sqlite.prepare(`INSERT INTO admin_scope_grants
      (tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,revoked_at,created_at)
      VALUES('self',?,?,'device-admin-1','self','synthetic','device',?,'fleet.manage',1,?,?,?,?,?)`)
    .run(crypto.randomUUID(), admin.issuer, device, REALM, NOW - 1, NOW + 86400000, revoked, NOW);
  const revision = () => x.db.sqlite.prepare('SELECT enrollment_revision FROM mcs_auto_enrollments WHERE device_id=?').get(DEVICE).enrollment_revision;
  // X限定grant: Yへのproposeは入口で403、proposal/revisionは不変
  grant(DEVICE);
  await assert.rejects(propose(x, { policy, sha, scope: scopeY, env: grantEnv, subject }), e => e.status === 403);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_enrollment_proposals').get().c, 0);
  assert.equal(revision(), 1);
  // Xへのproposeは成功する
  const { receipt } = await propose(x, { policy, sha, env: grantEnv, subject });
  assert.equal(receipt.enrollment_revision, 2);
  // 入口通過後のgrant失効はcommit guardで拒否しwrite/revisionを残さない
  const body = proposalBody({ policy, sha, revision: 2 });
  x.db.beforeBatch = async () => { x.db.sqlite.prepare("UPDATE admin_scope_grants SET revoked_at=? WHERE subject='device-admin-1'").run(NOW); };
  await assert.rejects(proposeEnrollment(body, { repo: x.repo, s: S, admin: { ...admin, subject }, now: NOW, env: grantEnv }),
    e => e.status === 403);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_enrollment_proposals').get().c, 1);
  assert.equal(revision(), 2);
});

// R32/CEN08+r39: admin新規admissionのscope.realm_epochは現在realm正本
// env.REALM_EPOCHへ直接束縛し、device経路はcredential登録realmへ束縛する。
// realm移行後に残ったOld active credential/pending enrollmentへ、
// Newの管理者権限・envでOld本文のproposal/previewを作らせない。
test('consent R32: 本文realm_epochを現在realm正本と登録credential realmへ束縛する', async t => {
  const x = setup(t); await seedCredential(x);
  seedEnrollment(x);
  const { policy, sha } = await seedPolicy(x);
  const OLD = 'realm-old';
  const oldScope = { ...SCOPE, realm_epoch: OLD };
  // admin propose: Old本文はenv.REALM_EPOCH(現在realm)と不一致で拒否、書込み無し
  await assert.rejects(propose(x, { policy, sha, scope: oldScope }),
    e => e.status === 403 && e.code === 'SCOPE_DENIED');
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_enrollment_proposals').get().c, 0);
  assert.equal(x.db.sqlite.prepare('SELECT enrollment_revision FROM mcs_auto_enrollments').get().enrollment_revision, 1);
  // device preview: credential登録realm(REALM)と本文realm(OLD)の不一致を拒否
  const previewReq = { schema_version: 'mcs.consent-preview-request.v3', request_id: uuid(), request_nonce: H,
    scope: oldScope, profile_sha256: PROFILE.profile_sha256, central_proposal_id: uuid() };
  await assert.rejects(issueConsentPreview(previewReq, { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: await signing() }),
    e => e.status === 403 && e.code === 'SCOPE_DENIED');
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_enrollment_receipts').get().c, 0);
  // r39: Old active credential+Old pending enrollmentが残存しても、admin proposeは
  // env現在realm(REALM)へ束縛されOld本文を拒否する(credential検索経路は使わない)
  x.db.sqlite.prepare('UPDATE device_credentials SET realm_epoch=?').run(OLD);
  x.db.sqlite.prepare('UPDATE mcs_auto_enrollments SET realm_epoch=?').run(OLD);
  await assert.rejects(propose(x, { policy, sha, scope: oldScope }),
    e => e.status === 403 && e.code === 'SCOPE_DENIED');
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_enrollment_proposals').get().c, 0);
  assert.equal(x.db.sqlite.prepare('SELECT enrollment_revision FROM mcs_auto_enrollments').get().enrollment_revision, 1);
  // New realmへ戻したenrollment/credentialへの正規proposeは成功する(positive)
  x.db.sqlite.prepare('UPDATE device_credentials SET realm_epoch=?').run(REALM);
  x.db.sqlite.prepare('UPDATE mcs_auto_enrollments SET realm_epoch=?').run(REALM);
  const { receipt } = await propose(x, { policy, sha });
  assert.equal(receipt.enrollment_revision, 2);
});

test('consent proposal: policy有効期限のcommit時再検査で期限切れ提案を拒否', async t => {
  const x = setup(t); await seedCredential(x);
  const { policy, sha } = await seedPolicy(x); seedEnrollment(x);
  x.db.sqlite.prepare('UPDATE mcs_auto_policy_versions SET valid_until=?').run(NOW + 100);
  x.db.beforeBatch = async () => { x.db.clock = () => NOW + 2000; };
  await assert.rejects(propose(x, { policy, sha }), e => e.status === 409);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM mcs_auto_enrollment_proposals').get().c, 0);
  assert.equal(x.db.sqlite.prepare('SELECT enrollment_revision FROM mcs_auto_enrollments').get().enrollment_revision, 1);
});

// R33(SEM10/CSDC_BACKEND): consent.expires_atはrequest時刻の検査だけでなく
// commit guardでも$NOWへ束縛する。短い期限が署名→batch間に越えた場合、
// enrollmentをactive化せずconfirm receiptも残さない。
test('consent R33: consent期限のcommit時再検査で期限切れactive化を拒否', async t => {
  const x = setup(t); await seedCredential(x);
  const { policy, sha } = await seedPolicy(x); seedEnrollment(x);
  CIPHERTEXT = x.db.sqlite.prepare('SELECT ciphertext FROM device_credentials').get().ciphertext;
  const sign = await signing();
  const { body: pbody } = await propose(x, { policy, sha });
  const { preview, previewSha } = await getPreview(x, pbody);
  // consent期限をNOW+100へ短縮(署名・読取り時点では有効)
  const consent = consentFrom(preview, { expires_at: NOW + 100 });
  const confirmReq = { schema_version: 'mcs.consent-confirm-request.v3', request_id: uuid(), request_nonce: H,
    preview_id: preview.preview_id, preview_sha256: previewSha, consent };
  const opts = { repo: x.repo, s: S, auth: auth(uuid()), now: NOW, signing: sign };
  // batch直前にDB clockをconsent期限超過へ進める → guard拒否。
  // $NOWはunixepoch()の秒粒度のため1秒超の前進が必要
  x.db.beforeBatch = async () => { x.db.clock = () => NOW + 2000; };
  await assert.rejects(confirmConsent(confirmReq, opts), e => e.status === 409);
  assert.equal(x.db.sqlite.prepare('SELECT state FROM mcs_auto_enrollments').get().state, 'pending');
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) c FROM mcs_auto_enrollment_receipts WHERE kind='confirm'").get().c, 0);
  // 期限内(NOW+86400000)のconsentはpositiveを保持する
  x.db.clock = () => NOW;
  const consent2 = consentFrom(preview);
  await confirmConsent(
    { schema_version: 'mcs.consent-confirm-request.v3', request_id: uuid(), request_nonce: H,
      preview_id: preview.preview_id, preview_sha256: previewSha, consent: consent2 },
    opts);
  assert.equal(x.db.sqlite.prepare('SELECT state FROM mcs_auto_enrollments').get().state, 'active');
});

// CEN03/C8: 4 flagは面別。AUTO OFF後も発行済みoperationのreceipt系
// (status/cancel-prestart/result/health)は現行の有効credentialで受領を続け、
// 新規start権限は発行しない。失効credentialだけでは受領できない。
test('broker: 面別flag gateとAUTO OFF後の限定receipt受領', async t => {
  const x = setup(t); await seedCredential(x);
  CIPHERTEXT = x.db.sqlite.prepare('SELECT ciphertext FROM device_credentials').get().ciphertext;
  const sign = await signing();
  const env = { ...x.env, SUPPORT_HOST: 'support.invalid', SUPPORT_ENABLED: 'true', RELEASE_ENABLED: 'true',
    REALM_EPOCH: REALM,
    MCS_AUTO_ENABLED: 'true', MCS_AUTO_ENROLLMENT_ENABLED: 'true', MCS_ROLLOUT_ENABLED: 'true',
    MCS_AUTO_SIGNING_KID: sign.kid, MCS_AUTO_PRIVATE_KEY: JSON.stringify(sign.privateJwk), MCS_AUTO_PINNED_KEYS: JSON.stringify(sign.pins) };
  const broker = createSupportBroker(() => NOW);
  const ident = { device_id: DEVICE, key_id: KEY_ID };
  const hit = async (path, e = env, body = {}) =>
    broker.fetch(await fleetRequest(path, body, ident, { now: NOW, host: 'support.invalid' }), e);
  const RECEIPTS = ['/v3/mcs/releases/status', '/v3/mcs/releases/cancel-prestart', '/v3/mcs/releases/result', '/v3/mcs/releases/health'];
  const NEW_OPS = ['/v3/mcs/releases/select', '/v3/mcs/releases/metadata', '/v3/mcs/releases/start', '/v3/mcs/releases/artifact'];
  // AUTO OFF: 新規operation面は404、receipt面はhandlerへ到達(空bodyで422等)
  const off = { ...env, MCS_AUTO_ENABLED: 'false' };
  for (const path of [...NEW_OPS, '/v3/mcs/releases/consent-preview'])
    assert.equal((await hit(path, off)).status, 404, `AUTO off ${path}`);
  for (const path of RECEIPTS)
    assert.notEqual((await hit(path, off)).status, 404, `AUTO off receipt ${path}`);
  // ENROLLMENT OFF: consent面のみ404、release/receipt面は影響なし
  const noEnrl = { ...env, MCS_AUTO_ENROLLMENT_ENABLED: 'false' };
  assert.equal((await hit('/v3/mcs/releases/consent-preview', noEnrl)).status, 404);
  assert.equal((await hit('/v3/mcs/releases/consent-confirm', noEnrl)).status, 404);
  assert.equal((await hit('/v3/mcs/releases/consent-revoke', noEnrl)).status, 404);
  for (const path of [...NEW_OPS.slice(0, 3), ...RECEIPTS])
    assert.notEqual((await hit(path, noEnrl)).status, 404, `ENROLLMENT off ${path}`);
  // 失効credentialではreceipt面も限定認証で拒否される
  x.db.sqlite.prepare("UPDATE device_credentials SET status='revoked'").run();
  for (const path of RECEIPTS)
    assert.ok([401, 403].includes((await hit(path, off)).status), `revoked ${path}`);
});
