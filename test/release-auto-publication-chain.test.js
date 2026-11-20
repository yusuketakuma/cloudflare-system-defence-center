import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fleetDatabase, NOW, KEY, fleetEnv, fleetRequest } from './support.js';
import { digest } from '../src/security.js';
import { encryptKey, bytes } from '../fleet/crypto.js';
import { canonical } from '../fleet/support/contracts.js';
import { hashAutoV3, canonicalAuto, validateAutoValue } from '../fleet/releases/auto/contracts.js';
import { hashReleaseCore, hashReleaseManifest } from '../fleet/releases/contracts.js';
import { verifyAutoEnvelope } from '../fleet/releases/auto/signatures.js';
import { createAutoBroker } from '../fleet/releases/auto/broker.js';
import { createPublicationBroker } from '../fleet/releases/auto/publication-broker.js';

// I5(CSDC側): publisher OIDC面(reserve→manifest→chunk→verify→finalize→register)から
// device面(select→metadata→start)までを1本のDB/storeで結合する。
// GitHub APIはfetcher差替えの合成応答、D1/R2は一時実装。実環境証拠ではない。
const sql = n => readFileSync(new URL('../fleet/migrations/' + n, import.meta.url), 'utf8');
const H = 'a'.repeat(64), H2 = 'b'.repeat(64), H3 = 'c'.repeat(64);
const TENANT = 'self', INSTALL = 'self', ENV_NAME = 'synthetic', STREAM = 'st', TD = 'td', REALM = 'realm-1';
const DEVICE = crypto.randomUUID(), KEY_ID = crypto.randomUUID();
const ROLLOUT_ID = crypto.randomUUID(), ASSIGNMENT_ID = crypto.randomUUID();
const POLICY_ID = crypto.randomUUID(), COHORT_ID = crypto.randomUUID();
const COMMIT = 'd'.repeat(40);
const VCLS = '5'.repeat(64), VTOOL = '6'.repeat(64);
const OIDC_REPO = '12345', OIDC_OWNER = '678', RUN_ID = '999', RUN_ATTEMPT = '1';
const WORKFLOW_SHA = 'a'.repeat(40), CLOSURE = 'c'.repeat(64);
const GITHUB_RELEASE_ID = 777001;
const CODE_SEQ = 5; // stream事前seedでcode_seq=5を予約(v1 verified相当より新しい系列)
const uuid = () => crypto.randomUUID();
const b64u = b => btoa(String.fromCharCode(...b)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const SCOPE = { product: 'hermes-mcs', tenant: TENANT, installation: INSTALL, device_id: DEVICE, realm_epoch: REALM, environment: ENV_NAME, stream_id: STREAM };
const PRODUCT_SCOPE = { product: 'hermes-mcs', environment: ENV_NAME, trust_domain: TD, stream_id: STREAM };
const PROFILE = { profile_id: 'auto-mini', profile_sha256: H, runtime_mode: 'standalone', os: 'macos', cpu: 'arm64', python: [3, 14], control_closure_sha256: 'f'.repeat(64) };
const SOURCE = { repository_id: 12345, repository_owner_id: 678, tag: 'v3.1.0',
  tag_oid: 'c'.repeat(40), commit: COMMIT, main_snapshot_sha: 'e'.repeat(40) };
const IDENT = { device_id: DEVICE, key_id: KEY_ID };
const MIGRATIONS = ['0018_releases.sql', '0019_release_apply.sql',
  '0020_mcs_auto_foundation.sql', '0021_mcs_auto_rollout.sql', '0022_mcs_auto_enrollment_profile.sql',
  '0023_mcs_auto_policy_admin.sql', '0024_mcs_auto_rollout_permission.sql', '0025_mcs_auto_publication_request.sql',
  '0026_mcs_auto_rollout_create.sql', '0027_mcs_auto_publication_finalize.sql', '0028_mcs_auto_select_requests.sql',
  '0029_mcs_auto_rollout_actions.sql', '0030_mcs_auto_wave_soak.sql', '0031_mcs_auto_oidc_jti.sql',
  '0032_mcs_auto_acceptances.sql', '0033_mcs_auto_publication_register.sql'];

function memStore() { const d = new Map(); return { data: d, async get(k) { return d.get(k) ?? null; }, async put(k, b) { d.set(k, b); } }; }

async function signing() {
  const pair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const kid = await digest(spki);
  return { kid, privateJwk: await crypto.subtle.exportKey('jwk', pair.privateKey),
    pins: [{ kid, purposes: ['mcs-auto-offer-v3', 'mcs-auto-compatibility-v3', 'mcs-auto-grant-v3', 'mcs-auto-ack-v3',
      'mcs-auto-status-v3', 'mcs-auto-health-ack-v3', 'mcs-publication-plan-v3', 'mcs-release-acceptance-v3'],
      spki: b64u(spki), not_before: 0, expires_at: 4102444800000 }] };
}

async function oidcFixture() {
  const pair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const jwk = { ...(await crypto.subtle.exportKey('jwk', pair.publicKey)), kid: 'pub-kid', alg: 'RS256', use: 'sig' };
  const claims = { iss: 'https://token.actions.githubusercontent.com', aud: 'csdc-publisher',
    repository_id: OIDC_REPO, repository_owner_id: OIDC_OWNER,
    workflow_ref: 'owner/repo/.github/workflows/release.yml@refs/heads/main',
    workflow_sha: WORKFLOW_SHA, run_id: RUN_ID, run_attempt: RUN_ATTEMPT,
    event_name: 'workflow_dispatch', ref: 'refs/heads/main',
    environment: 'mcs-release-publish', runner_environment: 'github-hosted',
    iat: Math.floor(NOW / 1000) - 10, nbf: Math.floor(NOW / 1000) - 10, exp: Math.floor(NOW / 1000) + 300 };
  const token = async () => {
    const payload = { ...claims, jti: uuid() };
    const data = b64u(new TextEncoder().encode(JSON.stringify({ alg: 'RS256', kid: 'pub-kid', typ: 'JWT' }))) + '.'
      + b64u(new TextEncoder().encode(JSON.stringify(payload)));
    const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', pair.privateKey, new TextEncoder().encode(data));
    return data + '.' + b64u(new Uint8Array(sig));
  };
  return { token, jwk };
}

async function setup(t) {
  const db = fleetDatabase(); t.after(() => db.close());
  for (const m of MIGRATIONS) db.sqlite.exec(sql(m));
  db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,?,'synthetic','Synthetic','active',?)")
    .run(TENANT, DEVICE, INSTALL, NOW);
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(REALM);
  const env0 = fleetEnv(db);
  const ciphertext = await encryptKey(env0, { tenant: TENANT, environment: ENV_NAME }, DEVICE, KEY_ID, KEY);
  db.sqlite.prepare(`INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch)
    VALUES(?,?,?,1,'active',?,?,?,?,?)`).run(TENANT, DEVICE, KEY_ID, ciphertext, env0.KEK_ID, await digest(bytes(KEY)), NOW, REALM);
  const sign = await signing();
  const oidc = await oidcFixture();
  const store = memStore();
  // fetcherはOIDC JWKSとGitHub API release照合の両方を捌く合成応答。
  let ghRelease = null;
  const fetcher = async url => {
    if (String(url).includes('token.actions.githubusercontent.com'))
      return new Response(JSON.stringify({ keys: [oidc.jwk] }), { status: 200 });
    if (String(url).includes('api.github.com')) {
      // registerのtag→commit peel照合: SOURCE.tag_oid(annotated tag object)→SOURCE.commit
      if (String(url).includes('/git/ref/tags/'))
        return new Response(JSON.stringify({ ref: 'refs/tags/' + SOURCE.tag, object: { sha: SOURCE.tag_oid, type: 'tag' } }),
          { status: 200, headers: { 'content-type': 'application/json' } });
      if (String(url).includes('/git/tags/'))
        return new Response(JSON.stringify({ sha: SOURCE.tag_oid, object: { sha: SOURCE.commit, type: 'commit' } }),
          { status: 200, headers: { 'content-type': 'application/json' } });
      return ghRelease ? new Response(JSON.stringify(ghRelease), { status: 200, headers: { 'content-type': 'application/json' } })
        : new Response('not found', { status: 404 });
    }
    throw new Error('UNEXPECTED_URL ' + url);
  };
  const env = { ...env0, SUPPORT_HOST: 'support.invalid', SUPPORT_ENABLED: 'true', RELEASE_ENABLED: 'true',
    REALM_EPOCH: REALM, MCS_AUTO_ENABLED: 'true', MCS_AUTO_ENROLLMENT_ENABLED: 'true', MCS_PUBLICATION_ENABLED: 'true',
    MCS_AUTO_SIGNING_KID: sign.kid, MCS_AUTO_PRIVATE_KEY: JSON.stringify(sign.privateJwk), MCS_AUTO_PINNED_KEYS: JSON.stringify(sign.pins),
    MCS_AUTO_OBJECT_STORE: store,
    MCS_PUBLISHER_REPOSITORY_ID: OIDC_REPO, MCS_PUBLISHER_OWNER_ID: OIDC_OWNER, MCS_PUBLISHER_OIDC_AUDIENCE: 'csdc-publisher',
    MCS_PUBLISHER_WORKFLOW_CLOSURE_SHA256: CLOSURE,
    MCS_PUBLISHER_STREAM: JSON.stringify({ product: 'hermes-mcs', trust_domain: TD, environment: ENV_NAME, stream_id: STREAM }),
    MCS_PUBLISHER_WORKFLOW_MAP: JSON.stringify({ [WORKFLOW_SHA]: CLOSURE }),
    MCS_GITHUB_API_TOKEN: 'synthetic-token', MCS_GITHUB_REPOSITORY: 'test-org/test-repo',
    MCS_VERIFIER_CLOSURE_SHA256: VCLS, MCS_VERIFIER_TOOLCHAIN_SHA256: VTOOL,
    MCS_PUBLISHER_RELEASE_POLICY: JSON.stringify({ download_origin: 'https://releases.example.com',
      max_attestation_ttl_ms: 86400000, plan_ttl_ms: 1800000, preflight_ttl_ms: 300000,
      max_artifact_bytes: 268435456, max_unpacked_bytes: 1073741824, max_archive_entries: 50000,
      download_timeout_ms: 300000, max_clock_skew_ms: 1000 }) };
  const pub = createPublicationBroker(() => NOW, { fetcher });
  const dev = createAutoBroker(() => NOW);
  const pubHit = async (path, body, { method = 'POST', raw, headers = {} } = {}) =>
    pub.fetch(new Request('https://support.invalid' + path, {
      method, headers: { authorization: 'Bearer ' + await oidc.token(), 'content-type': 'application/json', ...headers },
      body: method === 'PUT' ? (raw ?? body) : JSON.stringify(body ?? {}),
    }), env);
  const devHit = async (path, body) => {
    const res = await dev.fetch(await fleetRequest(path, body, IDENT, { now: NOW, host: 'support.invalid' }), env);
    return { status: res.status, data: await res.json().catch(() => null) };
  };
  const devRaw = async (path, body) => dev.fetch(await fleetRequest(path, body, IDENT, { now: NOW, host: 'support.invalid' }), env);
  return { db, env, sign, oidc, store, pubHit, devHit, devRaw, setGhRelease: r => { ghRelease = r; } };
}

// ---- publisher側材料 ----
const BUNDLE = (() => { const b = new Uint8Array(3000); for (let i = 0; i < b.length; i++) b[i] = i % 251; return b; })();
const IMAGE = new TextEncoder().encode('synthetic-release-notes-image');
const CORE = { schema_version: 'sdc.release.core.v1', product: 'hermes-mcs', trust_domain: TD,
  environment: ENV_NAME, stream_id: STREAM, code_seq: CODE_SEQ, commit: COMMIT,
  artifact: { format: 'git-bundle-v2', object_format: 'sha1', sha256: null, size: BUNDLE.length },
  lock_sha256: '0'.repeat(64), platforms: [{ os: 'macos', cpu: 'arm64', python: [3, 14] }],
  minimum_updater: [3, 13, 0],
  schema: { accepts_installed: [1, 2], target: 2, migration: 'none', rollback_requires_db_restore: false },
  apply: { quiesce_required: true, restart_required: true },
  recovery: { code_rollback: 'previous_release', db_recovery: 'separate_approval' } };
const ATTESTATION = { schema_version: 'sdc.release.attestation.v1', release_id: '0'.repeat(64),
  kid: '7'.repeat(64), core: {}, issued_at: NOW - 1000 };

const LANES = ['lint-test', 'hygiene', 'standalone-sdk', 'incident-gates', 'macos', 'hermes-integration'];
function acceptanceFor(releaseId) {
  return { schema_version: 'mcs.release-acceptance.v3', acceptance_id: uuid(), source: SOURCE,
    mode: 'full_run', policy_sha256: H,
    lanes: LANES.map(lane => ({ lane, source_commit: COMMIT, environment_digest: H, suite_digest: H,
      evidence_sha256: H, measured_result: 'success', coverage: 'executed', reused_from_commit: null,
      impact_review_sha256: null, resolution_evidence_sha256: null, job_ref: null, unexecuted_reason: null })),
    release_checks_digest: H, unresolved_product_failures: [], accepted: true, accepted_at: NOW, approved_actor: 'release-operator' };
}

// v1 release_bindings/trust_versions/attestationsをseed(finalizeのattestation resolverが読む)。
function seedV1Attestation(db) {
  db.sqlite.prepare(`INSERT INTO release_trust_versions(product,trust_domain,environment,stream_id,root_version,trust_digest,previous_trust_digest,metadata_epoch,not_before,expires_at,trust,proof,created_at)
    VALUES(?,?,?, ?,1,?,NULL,1,?,?,?, '[]',?)`)
    .run('hermes-mcs', TD, ENV_NAME, STREAM, H3, NOW - 10000, NOW + 86400000,
      JSON.stringify({ product: 'hermes-mcs', trust_domain: TD, environment: ENV_NAME, stream_id: STREAM,
        root_version: 1, metadata_epoch: 1, not_before: NOW - 10000, expires_at: NOW + 86400000, previous_trust_digest: null }), NOW);
  db.sqlite.prepare(`INSERT INTO release_trust_current(product,trust_domain,environment,stream_id,root_version,trust_digest,metadata_epoch,updated_at)
    VALUES(?,?,?,?,1,?,1,?)`).run('hermes-mcs', TD, ENV_NAME, STREAM, H3, NOW);
  db.sqlite.prepare(`INSERT INTO release_bindings(product,trust_domain,environment,stream_id,code_seq,release_id,metadata_epoch,created_at)
    VALUES(?,?,?,?,?,?,1,?)`).run('hermes-mcs', TD, ENV_NAME, STREAM, CODE_SEQ, H2, NOW);
  db.sqlite.prepare(`INSERT INTO release_attestations(manifest_digest,trust_digest,product,trust_domain,environment,stream_id,code_seq,release_id,metadata_epoch,signer_kid,issued_at,not_before,expires_at,signer_not_before,signer_expires_at,attestation,created_at)
    VALUES(?,?,?,?,?,?,?,?,1,?,?,?,?,?,?,?,?)`)
    .run('9'.repeat(64), H3, 'hermes-mcs', TD, ENV_NAME, STREAM, CODE_SEQ, H2, '7'.repeat(64),
      NOW, NOW - 1000, NOW - 1, NOW - 10000, NOW + 86400000,
      JSON.stringify({ ...ATTESTATION, note: 'expired-newer' }), NOW);
  db.sqlite.prepare(`INSERT INTO release_attestations(manifest_digest,trust_digest,product,trust_domain,environment,stream_id,code_seq,release_id,metadata_epoch,signer_kid,issued_at,not_before,expires_at,signer_not_before,signer_expires_at,attestation,created_at)
    VALUES(?,?,?,?,?,?,?,?,1,?,?,?,?,?,?,?,?)`)
    .run(H, H3, 'hermes-mcs', TD, ENV_NAME, STREAM, CODE_SEQ, H2, '7'.repeat(64),
      NOW - 1000, NOW - 1000, NOW + 86400000, NOW - 10000, NOW + 86400000,
      JSON.stringify(ATTESTATION), NOW);
}

// ---- device側材料(e2eと同型) ----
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
async function seedRollout(db, { policySha, pubId, releaseId }) {
  db.sqlite.prepare(`INSERT INTO mcs_rollouts(rollout_id,product,trust_domain,environment,stream_id,publication_id,target_release_id,
    rollout_policy_id,rollout_policy_revision,rollout_policy_sha256,cohort_id,cohort_sha256,cohort_sealed,cohort_size,current_stage,status,
    revision,authorization_epoch,allocation_epoch,health_revision,freeze_at,pause_reason,requires_manual_advance,created_at,updated_at)
    VALUES(?,'hermes-mcs',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(ROLLOUT_ID, TD, ENV_NAME, STREAM, pubId, releaseId, POLICY_ID, 1, policySha, COHORT_ID, H3, 1, 1,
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

const refFor = seq => ({ release_id: '9'.repeat(64), code_seq: seq, source_commit: '8'.repeat(40), artifact_sha256: '7'.repeat(64), artifact_size: 100 });
const selectReq = (f, over = {}) => ({ schema_version: 'mcs.selection-request.v3', request_id: uuid(), request_nonce: H2, scope: SCOPE, profile: PROFILE,
  current_release: refFor(1), verified_release: refFor(1), consent_id: f.consentId,
  local_consent_epoch: 1, policy_epoch: 1, runtime_generation: 1, ...over });

test('I5: OIDC publish(reserve→finalize→register)→device select→start→result→health→artifact bytes取得が結合する', async t => {
  const f = await setup(t);
  // streamをcode_seq=5開始へ事前seedし、v1 attestationも同seqでseed
  f.db.sqlite.prepare(`INSERT INTO mcs_auto_streams(product,trust_domain,environment,stream_id,next_code_seq,highest_reserved,revision,updated_at)
    VALUES('hermes-mcs',?,?,?,5,4,1,?)`).run(TD, ENV_NAME, STREAM, NOW);
  seedV1Attestation(f.db);
  const policySha = await seedPolicy(f.db);
  const consentId = await seedConsent(f.db, policySha);

  // materials: acceptanceを中央表へ直接seed(acceptance.js経路は別試験で検証済み)
  const acceptance = acceptanceFor();
  const acceptanceSha = await hashAutoV3('release-acceptance', acceptance);
  f.db.sqlite.prepare(`INSERT INTO mcs_auto_acceptances(acceptance_id,acceptance_sha256,source_commit,tag,request_id,acceptance_raw,envelope_raw,actor_ref,created_at)
    VALUES(?,?,?,?,?,?,?,?,?)`)
    .run(acceptance.acceptance_id, acceptanceSha, COMMIT, SOURCE.tag, uuid(),
      canonicalAuto(acceptance, { definition: 'ReleaseAcceptance' }), '{}', H, NOW);

  // bundle artifactのshaをcoreへ焼き込み
  const bundleSha = await digest(BUNDLE);
  const core = { ...CORE, artifact: { ...CORE.artifact, sha256: bundleSha } };
  const releaseId = await hashReleaseCore(core);
  const release = { release_id: releaseId, code_seq: CODE_SEQ, source_commit: COMMIT,
    artifact_sha256: bundleSha, artifact_size: BUNDLE.length };

  // 1) reserve
  const buildReq = { schema_version: 'mcs.build-request.v3', request_id: H,
    source: SOURCE, acceptance_id: acceptance.acceptance_id, acceptance_sha256: acceptanceSha,
    upstream_run_id: 47524280364, upstream_run_attempt: 1,
    publisher_source_commit: 'f'.repeat(40), publisher_policy_sha256: H, created_at: NOW };
  const res = await f.pubHit('/v3/mcs/publications/reserve', buildReq);
  assert.equal(res.status, 200);
  const reservation = await res.json();
  const pubId = reservation.publication_id;
  assert.equal(reservation.code_seq, CODE_SEQ); assert.equal(reservation.fencing_token, 5);

  // 2) object manifest + chunk PUT + verify(bundle bytesをready化)
  const chunkSha = await digest(BUNDLE);
  const manifest = { schema_version: 'mcs.object-manifest-request.v3', request_id: uuid(), publication_id: pubId,
    expected_revision: reservation.revision, fencing_token: reservation.fencing_token,
    sha256: bundleSha, size: BUNDLE.length, content_type: 'application/octet-stream',
    chunks: [{ index: 0, sha256: chunkSha, size: BUNDLE.length }] };
  const mRes = await (await f.pubHit('/v3/mcs/publications/object-manifests', manifest)).json();
  assert.equal(mRes.state, 'manifest_fixed');
  const put = await f.pubHit(`/v3/mcs/publications/objects/${bundleSha}/chunks/0`, null, { method: 'PUT', raw: BUNDLE, headers: {
    'x-mcs-request-id': uuid(), 'x-mcs-publication-id': pubId, 'x-mcs-fencing-token': String(reservation.fencing_token),
    'x-mcs-object-manifest-sha256': mRes.manifest_sha256 } });
  assert.equal(put.status, 200);
  const verify = { schema_version: 'mcs.object-verify-request.v3', request_id: uuid(), publication_id: pubId,
    expected_revision: reservation.revision, fencing_token: reservation.fencing_token, manifest_sha256: mRes.manifest_sha256 };
  const vRes = await (await f.pubHit('/v3/mcs/publications/objects/verify', verify)).json();
  assert.equal(vRes.state, 'ready');

  // 説明画像も公開asset集合に含める(5 metadata/bundleだけのsubset登録ではexact照合できない)。
  const imageSha = await digest(IMAGE);
  const imageManifest = { ...manifest, request_id: uuid(), sha256: imageSha, size: IMAGE.length,
    content_type: 'image/png', chunks: [{ index: 0, sha256: imageSha, size: IMAGE.length }] };
  const imageMRes = await (await f.pubHit('/v3/mcs/publications/object-manifests', imageManifest)).json();
  const imagePut = await f.pubHit(`/v3/mcs/publications/objects/${imageSha}/chunks/0`, null, { method: 'PUT', raw: IMAGE, headers: {
    'x-mcs-request-id': uuid(), 'x-mcs-publication-id': pubId, 'x-mcs-fencing-token': String(reservation.fencing_token),
    'x-mcs-object-manifest-sha256': imageMRes.manifest_sha256 } });
  assert.equal(imagePut.status, 200);
  const imageVRes = await (await f.pubHit('/v3/mcs/publications/objects/verify',
    { ...verify, request_id: uuid(), manifest_sha256: imageMRes.manifest_sha256 })).json();
  assert.equal(imageVRes.state, 'ready');

  // 3) finalize: core/compatibility/candidate assets→署名PublishPlan、phase=packaged
  const compatPayload = { schema_version: 'mcs.compatibility.v3', scope: PRODUCT_SCOPE, target: release, profile: PROFILE,
    bases: [{ base_release_id: '6'.repeat(64), base_commit: '5'.repeat(40), base_schema: 2, base_profile_sha256: PROFILE.profile_sha256,
      config_contract_sha256: H2, data_contract_sha256: H3, control_closure_sha256: PROFILE.control_closure_sha256 }],
    target_schema: 2, allowed_class: 'code-only-compatible',
    config_contract_sha256: H2, data_contract_sha256: H3, classification_evidence_sha256: H2,
    db_migration: false, runtime_change: false, configuration_change: false, authorization_expansion: false, issued_at: NOW - 1000 };
  const finReq = { schema_version: 'mcs.publication-finalize-request.v3', publication_id: pubId,
    expected_revision: reservation.revision, fencing_token: reservation.fencing_token,
    release_core_json: JSON.stringify(core), compatibility_payloads: [compatPayload],
    candidate_assets: [{ name: 'hermes-mcs.bundle', sha256: bundleSha, size: BUNDLE.length, media_type: 'application/octet-stream' },
      { name: 'notes.png', sha256: imageSha, size: IMAGE.length, media_type: 'image/png' }] };
  const finRes = await f.pubHit('/v3/mcs/publications/finalize', finReq);
  assert.equal(finRes.status, 200, JSON.stringify(await finRes.clone().json().catch(() => null)));
  const initialEnvelope = await finRes.json();
  const pubRow = f.db.sqlite.prepare('SELECT * FROM mcs_auto_publications WHERE publication_id=?').get(pubId);
  assert.equal(pubRow.phase, 'packaged'); assert.equal(pubRow.revision, 2);

  // finalize後のauthorize retryでは、request_idが変わっても同じobject bytesを
  // content-addressedに再利用し、保存済みfinalize envelopeへ到達できる。
  const retryMRes = await (await f.pubHit('/v3/mcs/publications/object-manifests',
    { ...manifest, request_id: uuid() })).json();
  assert.equal(retryMRes.state, 'ready');
  assert.equal(retryMRes.manifest_sha256, mRes.manifest_sha256);
  const retryFin = await f.pubHit('/v3/mcs/publications/finalize', finReq);
  assert.equal(retryFin.status, 200);
  assert.equal((await retryFin.json()).payload, initialEnvelope.payload);

  // 4) register: plan.assetsからGithubVerificationを構成しGitHub API合成応答を供給
  const envelope = JSON.parse(pubRow.finalize_response_raw);
  const planBytes = Uint8Array.from(atob(envelope.payload.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
  const plan = JSON.parse(new TextDecoder().decode(planBytes));

  // publisherは中央生成metadata bytesをplanのrevision/fencing/hashへ束縛して取得できる。
  const coreAsset = plan.assets.find(a => a.name === 'release-core.json');
  const assetRead = await f.pubHit('/v3/mcs/publications/assets/read', {
    schema_version: 'mcs.publication-asset-read-request.v3', request_id: uuid(), publication_id: pubId,
    expected_revision: pubRow.revision, fencing_token: pubRow.fencing_token,
    asset_name: coreAsset.name, sha256: coreAsset.sha256, size: coreAsset.size });
  assert.equal(assetRead.status, 200, JSON.stringify(await assetRead.clone().json().catch(() => null)));
  const assetDoc = await assetRead.json();
  assert.equal(assetDoc.schema_version, 'mcs.publication-asset.v3');
  assert.equal(atob(assetDoc.content_base64), canonical(core));

  const verificationAssets = plan.assets.map((a, i) => ({ asset_id: i + 1, name: a.name, sha256: a.sha256, size: a.size, verified: true }));
  const verification = { schema_version: 'mcs.github-verification.v3', publication_id: pubId,
    github_release_id: GITHUB_RELEASE_ID, source: SOURCE,
    publisher_run_id: Number(RUN_ID), publisher_run_attempt: Number(RUN_ATTEMPT),
    verifier_closure_sha256: VCLS, toolchain_sha256: VTOOL,
    release_attestation_evidence_sha256: H, release_verified: true, immutable: true,
    assets: verificationAssets, observed_at: NOW };
  verification.release_attestation_evidence_sha256 = await digest(canonical({
    github_release_id: verification.github_release_id, tag: verification.source.tag,
    commit: verification.source.commit,
    assets: verificationAssets.map(({ asset_id, name, size, sha256 }) => ({ asset_id, name, size, sha256 })),
    observed_at: verification.observed_at }));
  f.setGhRelease({ id: GITHUB_RELEASE_ID, tag_name: SOURCE.tag, draft: false, immutable: true, prerelease: false,
    target_commitish: COMMIT,
    assets: verificationAssets.map(a => ({ id: 100 + a.asset_id, name: a.name, size: a.size, digest: 'sha256:' + a.sha256 })) });
  const regReq = { schema_version: 'mcs.publication-register-request.v3', publication_id: pubId,
    expected_revision: pubRow.revision, fencing_token: pubRow.fencing_token, verification };
  const regRes = await f.pubHit('/v3/mcs/publications/register', regReq);
  assert.equal(regRes.status, 200, JSON.stringify(await regRes.clone().json().catch(() => null)));
  const record = await regRes.json();
  assert.equal(record.schema_version, 'mcs.publication-record.v3');
  assert.equal(record.release.release_id, releaseId);
  assert.ok(record.assets.some(a => a.name === 'notes.png'));
  assert.equal(f.db.sqlite.prepare('SELECT phase FROM mcs_auto_publications WHERE publication_id=?').get(pubId).phase, 'registered');

  // 5) device側seedをpublication成果へ束縛してselect/start
  await seedRollout(f.db, { policySha, pubId, releaseId });
  const f2 = { ...f, consentId, policySha, releaseId, release, pubId };
  const sel = await f.devHit('/v3/mcs/releases/select', selectReq(f2));
  assert.equal(sel.status, 200);
  const offer = await verifyAutoEnvelope(sel.data, { purpose: 'mcs-auto-offer-v3', pins: f.sign.pins, now: NOW, expected: { schema_version: 'mcs.offer.v3' } });
  assert.equal(offer.status, 'candidate'); assert.equal(offer.reason, 'ELIGIBLE');
  assert.equal(offer.selected.publication_id, pubId);
  assert.equal(offer.selected.release.release_id, releaseId);
  assert.equal(offer.selected.manifest_digest, await hashReleaseManifest(ATTESTATION));

  // metadata: attestation/compatibilityが登録publicationから返る
  for (const kind of ['attestation', 'compatibility']) {
    const meta = await f.devHit('/v3/mcs/releases/metadata',
      { schema_version: 'mcs.metadata-request.v3', request_id: uuid(), request_nonce: H2,
        scope: SCOPE, release_id: releaseId, kind, profile_sha256: PROFILE.profile_sha256 });
    assert.equal(meta.status, 200, kind);
  }

  // 6) start→status→result→health: register済publicationへ束縛したoperation lifecycle
  const compatRow = f.db.sqlite.prepare("SELECT bytes FROM mcs_auto_publication_assets WHERE publication_id=? AND asset_name='compatibility.json'").get(pubId);
  const storedCompat = await verifyAutoEnvelope(JSON.parse(compatRow.bytes)[0],
    { purpose: 'mcs-auto-compatibility-v3', pins: f.sign.pins, now: NOW, expected: { schema_version: 'mcs.compatibility.v3' } });
  const compatSha = await hashAutoV3('compatibility', storedCompat);
  const manifestDigest = await hashReleaseManifest(ATTESTATION);
  const rolloutBinding = { rollout_id: ROLLOUT_ID, assignment_id: ASSIGNMENT_ID, policy_sha256: policySha,
    cohort_sha256: H3, allocation_epoch: 1, authorization_epoch: 1, stage: 'self', wave_index: 1 };
  const preflight = { schema_version: 'mcs.prepared-public.v3', local_preflight_id: uuid(), local_backup_evidence_id: uuid(),
    current_release: refFor(1), target_release: release, profile_sha256: PROFILE.profile_sha256,
    control_closure_sha256: PROFILE.control_closure_sha256, config_contract_sha256: H2, data_contract_sha256: H3,
    installed_schema: 1, prepare_nonce: H2, execution_revision: 1, runtime_generation: 1, boot_id: H3,
    resources_verified: true, observed_at: NOW - 1000, rollout: rolloutBinding };
  const startBody = { schema_version: 'mcs.start-request.v3', request_id: uuid(), request_nonce: H2,
    operation_id: uuid(), scope: SCOPE, consent_id: consentId, local_consent_epoch: 1, policy_epoch: 1,
    rollout_epoch: 1, publication_id: pubId, manifest_digest: manifestDigest, compatibility_sha256: compatSha,
    preflight, preflight_sha256: await hashAutoV3('prepared-public', preflight),
    attempt_key: await hashAutoV3('automatic-attempt', { scope: SCOPE, source_target_commit: release.source_commit,
      profile_sha256: PROFILE.profile_sha256, config_contract_sha256: H2, data_contract_sha256: H3 }),
    window: { starts_at: NOW - 60000, ends_at: NOW + 3600000 }, rollout: rolloutBinding };
  const started = await f.devHit('/v3/mcs/releases/start', startBody);
  assert.equal(started.status, 200);
  const grant = await verifyAutoEnvelope(started.data, { purpose: 'mcs-auto-grant-v3', pins: f.sign.pins, now: NOW, expected: { schema_version: 'mcs.start-grant.v3' } });
  assert.equal(grant.operation_id, startBody.operation_id);
  assert.equal(grant.target.release_id, releaseId);

  const st = await f.devHit('/v3/mcs/releases/status',
    { schema_version: 'mcs.status-request.v3', request_id: uuid(), request_nonce: H2, scope: SCOPE,
      operation_id: startBody.operation_id, kind: 'start', object_id: grant.grant_id });
  assert.equal(st.status, 200);
  const outcome = { schema_version: 'mcs.outcome.v3', report_id: uuid(), request_nonce: H2, report_sequence: 1,
    scope: SCOPE, operation_id: startBody.operation_id, grant_id: grant.grant_id, attempt_key: grant.attempt_key,
    target: grant.target, installed: grant.target, verified_installed: grant.target,
    state: 'verified', readiness: 'ready', runtime_generation: grant.runtime_generation,
    started_at: NOW - 2000, observed_at: NOW - 1000, verified_at: NOW - 1500,
    local_proof_id: uuid(), error_code: 'NONE', rollout: grant.rollout };
  const outRes = await f.devHit('/v3/mcs/releases/result', outcome);
  assert.equal(outRes.status, 200);
  assert.equal(f.db.sqlite.prepare('SELECT phase FROM mcs_auto_operations WHERE operation_id=?').get(startBody.operation_id).phase, 'verified');

  const obs = { schema_version: 'mcs.health-observation.v3', report_id: uuid(), request_nonce: H2,
    health_sequence: 1, scope: SCOPE, rollout: grant.rollout, operation_id: startBody.operation_id,
    grant_id: grant.grant_id, target: grant.target, runtime_generation: grant.runtime_generation,
    boot_id: grant.boot_id, local_runtime_proof_id: uuid(), status: 'healthy', reason_code: 'NONE', observed_at: NOW - 500 };
  const hl = await f.devHit('/v3/mcs/releases/health', obs);
  assert.equal(hl.status, 200);
  assert.ok(f.db.sqlite.prepare('SELECT healthy_since FROM mcs_auto_health_heads WHERE operation_id=?').get(startBody.operation_id).healthy_since !== null);

  // 7) artifact: deviceが登録publicationのbundle bytesをそのまま取得できる
  const artRes = await f.devRaw('/v3/mcs/releases/artifact',
    { schema_version: 'mcs.read-artifact-request.v3', request_id: uuid(), request_nonce: H2,
      scope: SCOPE, release_id: releaseId, artifact_sha256: bundleSha, artifact_size: BUNDLE.length });
  assert.equal(artRes.status, 200);
  const got = new Uint8Array(await artRes.arrayBuffer());
  assert.equal(got.length, BUNDLE.length);
  assert.equal(await digest(got), bundleSha);
});
