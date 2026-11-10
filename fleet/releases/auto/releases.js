import { HttpError, strictJSON, digest } from '../../../src/security.js';
import { canonical } from '../../support/contracts.js';
import { hashReleaseCore, hashReleaseManifest } from '../contracts.js';
import { AUTO_LIMITS, hashAutoV3, parseAutoInput, canonicalAuto, validateAutoValue } from './contracts.js';
import { signAutoPayload, verifyAutoEnvelope } from './signatures.js';
import { autoAttemptId, deviceConflictGuard, slotFreeGuard, slotInsert, slotRelease, AUTO_UNRESOLVED_PHASES } from './repository.js';
import { activePolicy } from './rollout.js';
import { derivedUuid } from './consent.js';

// C6 device read経路: /v3/mcs/releases/select。
// SelectionRequestをscope/consent/enrollment/epochへ束縛し、active rolloutの
// 凍結assignment・登録publication・署名compatibilityからOfferを構成する。
// candidateでない場合もstatus='none'+reasonの署名Offerを返し、
// request_id単位で保存応答をreplayする(SEM12)。select自体は実行権を与えない。
const check = (ok, status = 400, code = 'CONTRACT_INVALID') => { if (!ok) throw new HttpError(status, code); };
const OFFER_TTL_MS = 600000;
const STAGE_ORDER = ['self', 'pilot', 'pct10', 'pct50', 'general'];
const NONE_REASONS = new Set(['NO_NEW_RELEASE', 'COHORT_WAIT', 'MAINTENANCE_REQUIRED', 'POLICY_HOLD', 'PROFILE_UNQUALIFIED']);

const scopeMatches = (scope, s) => scope.product === 'hermes-mcs' && scope.tenant === s.tenant
  && scope.installation === s.installation && scope.environment === s.environment;
// R32/CEN08: realm_epochはdevice credential正本へ束縛する(本文の自己申告を信用しない)。
const realmBound = (scope, credential) => !!credential && credential.realm_epoch === scope.realm_epoch;
// credential scopeにはstream_id/trust_domainが無いため、enrollment行の登録値と照合する。
const enrollmentMatchesScope = (enrollment, scope) => enrollment
  && enrollment.product === scope.product && enrollment.environment === scope.environment
  && enrollment.stream_id === scope.stream_id;

const rolloutRow = (repo, trust) => repo.db.prepare(
  `SELECT * FROM mcs_rollouts WHERE product='hermes-mcs' AND trust_domain=? AND environment=? AND stream_id=? AND status='active'`)
  .bind(trust.trust_domain, trust.environment, trust.stream_id).first();

const latestRolloutEpoch = async (repo, trust) => {
  const row = await repo.db.prepare(
    `SELECT authorization_epoch FROM mcs_rollouts WHERE product='hermes-mcs' AND trust_domain=? AND environment=? AND stream_id=?
     ORDER BY created_at DESC, rollout_id DESC LIMIT 1`)
    .bind(trust.trust_domain, trust.environment, trust.stream_id).first();
  return row ? row.authorization_epoch : 1;
};

function standingConsent(enrollment) {
  if (!enrollment.consent_raw) return null;
  try { return validateAutoValue(JSON.parse(enrollment.consent_raw), { definition: 'StandingConsent' }); }
  catch { return null; }
}

// consent/enrollment/policyの現在有効性を評価し、問題時はnone reasonを返す。
async function consentGate(request, enrollment, now) {
  const profileSha = request.profile.profile_sha256;
  if (enrollment.state !== 'active') return 'POLICY_HOLD';
  if (enrollment.profile_sha256 !== profileSha || !enrollment.profile_raw) return 'PROFILE_UNQUALIFIED';
  if (enrollment.expires_at !== null && enrollment.expires_at <= now) return 'POLICY_HOLD';
  if (enrollment.local_consent_epoch !== request.local_consent_epoch
    || enrollment.central_policy_epoch !== request.policy_epoch) return 'POLICY_HOLD';
  if (enrollment.consent_id !== request.consent_id || !enrollment.consent_sha256) return 'POLICY_HOLD';
  const consent = standingConsent(enrollment);
  if (!consent || consent.enabled !== true || consent.expires_at <= now) return 'POLICY_HOLD';
  if (consent.consent_id !== request.consent_id || consent.allowed_class !== 'code-only-compatible') return 'POLICY_HOLD';
  if (canonical(consent.scope) !== canonical(request.scope)) return 'POLICY_HOLD';
  if (canonical(consent.profile) !== canonical(request.profile)) return 'PROFILE_UNQUALIFIED';
  if (consent.local_consent_epoch !== request.local_consent_epoch || consent.policy_epoch !== request.policy_epoch) return 'POLICY_HOLD';
  if (await hashAutoV3('standing-consent', consent) !== enrollment.consent_sha256) return 'POLICY_HOLD';
  return null;
}

async function assetJson(repo, publicationId, name) {
  const row = await repo.db.prepare('SELECT bytes FROM mcs_auto_publication_assets WHERE publication_id=? AND asset_name=?')
    .bind(publicationId, name).first();
  return row ? strictJSON(row.bytes, AUTO_LIMITS.depth) : null;
}

// release-core.jsonの内容を登録publicationへ束縛してReleaseRefを再構成する。
// release_idはv1 hashReleaseCoreの決定的値で、pub.core_digestと一致必須。
async function releaseRef(core, pub) {
  check(core && typeof core === 'object' && core.schema_version === 'sdc.release.core.v1'
    && core.code_seq === pub.code_seq && core.commit === pub.source_commit
    && core.artifact && typeof core.artifact.sha256 === 'string' && Number.isSafeInteger(core.artifact.size)
    && core.artifact.size >= 1, 409, 'PUBLICATION_INVALID');
  const releaseId = await hashReleaseCore(core);
  check(releaseId === pub.core_digest, 409, 'PUBLICATION_INVALID');
  const release = { release_id: releaseId, code_seq: pub.code_seq, source_commit: pub.source_commit,
    artifact_sha256: core.artifact.sha256, artifact_size: core.artifact.size };
  validateAutoValue(release, { definition: 'ReleaseRef' });
  return release;
}

// attestation assetはpayload objectまたは署名envelopeのいずれかを許容し、
// manifest_digestはattestation payloadのv1 hashとする。
function attestationPayload(value) {
  if (value && typeof value === 'object' && !Array.isArray(value)
    && value.schema_version === 'sdc.release.attestation.v1') return value;
  if (value && typeof value === 'object' && typeof value.payload === 'string' && typeof value.signature === 'string') {
    try {
      const b64 = value.payload.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - value.payload.length % 4) % 4);
      const inner = strictJSON(new TextDecoder('utf-8', { fatal: true }).decode(
        Uint8Array.from(atob(b64), c => c.charCodeAt(0))), AUTO_LIMITS.depth);
      if (inner && inner.schema_version === 'sdc.release.attestation.v1') return inner;
    } catch { /* fallthrough */ }
  }
  return null;
}

// compatibility.json内の署名envelopeから、scope/target/profileが一致する
// payloadを選ぶ。envelope署名自体の検証失敗は改竄としてfail-closedに伝播する。
async function compatibilityFor(repo, pub, release, profile, productScope, signing, now) {
  const bytes = await assetJson(repo, pub.publication_id, 'compatibility.json');
  check(Array.isArray(bytes), 409, 'PUBLICATION_INVALID');
  for (const envelope of bytes) {
    const payload = await verifyAutoEnvelope(envelope, {
      purpose: 'mcs-auto-compatibility-v3', pins: signing.pins, now,
      expected: { schema_version: 'mcs.compatibility.v3' },
    });
    if (canonical(payload.scope) !== canonical(productScope)) continue;
    if (canonical(payload.target) !== canonical(release)) continue;
    if (canonical(payload.profile) !== canonical(profile)) continue;
    return { payload, sha256: await hashAutoV3('compatibility', payload) };
  }
  return null;
}

async function candidateOffer(repo, s, auth, request, rollout, signing, now) {
  const productScope = { product: 'hermes-mcs', environment: rollout.environment, trust_domain: rollout.trust_domain, stream_id: rollout.stream_id };
  const profileSha = request.profile.profile_sha256;
  const deny = reason => ({ status: 'none', reason, selected: null, rollout_epoch: rollout.authorization_epoch });
  if (!STAGE_ORDER.includes(rollout.current_stage)) return deny('COHORT_WAIT');
  try { await activePolicy(repo, rollout, now); }
  catch (error) { if (error instanceof HttpError) return deny('POLICY_HOLD'); throw error; }
  const assignment = await repo.db.prepare(
    `SELECT * FROM mcs_rollout_assignments WHERE rollout_id=? AND tenant_id=? AND installation_id=? AND device_id=? AND profile_sha256=?`)
    .bind(rollout.rollout_id, s.tenant, request.scope.installation, auth.device, profileSha).first();
  if (!assignment || assignment.status !== 'assigned' || assignment.assigned_stage !== rollout.current_stage) return deny('COHORT_WAIT');
  if (assignment.start_by !== null && assignment.start_by <= now) return deny('COHORT_WAIT');
  if (assignment.target_release_id !== rollout.target_release_id) return deny('COHORT_WAIT');
  const wave = await repo.db.prepare(
    'SELECT state FROM mcs_rollout_waves WHERE rollout_id=? AND stage=? AND wave_index=?')
    .bind(rollout.rollout_id, assignment.assigned_stage, assignment.wave_index).first();
  if (!wave || wave.state !== 'active') return deny('COHORT_WAIT');
  const pub = await repo.db.prepare('SELECT * FROM mcs_auto_publications WHERE publication_id=?')
    .bind(rollout.publication_id).first();
  if (!pub || pub.phase !== 'registered'
    || pub.product !== productScope.product || pub.trust_domain !== productScope.trust_domain
    || pub.environment !== productScope.environment || pub.stream_id !== productScope.stream_id) return deny('POLICY_HOLD');
  const record = await repo.db.prepare('SELECT * FROM mcs_auto_publication_records WHERE publication_id=?')
    .bind(pub.publication_id).first();
  if (!record) return deny('POLICY_HOLD');
  let publicationRecord;
  try { publicationRecord = validateAutoValue(JSON.parse(record.record_raw), { definition: 'PublicationRecord' }); }
  catch { return deny('POLICY_HOLD'); }
  if (publicationRecord.suspended === true) return deny('POLICY_HOLD');
  const core = await assetJson(repo, pub.publication_id, 'release-core.json');
  const attestation = attestationPayload(await assetJson(repo, pub.publication_id, 'release-attestation.initial.json'));
  const release = await releaseRef(core, pub);
  if (release.release_id !== rollout.target_release_id || release.release_id !== assignment.target_release_id) return deny('COHORT_WAIT');
  if (release.code_seq <= Math.max(request.current_release.code_seq, request.verified_release.code_seq)) return deny('NO_NEW_RELEASE');
  const manifestDigest = attestation ? await hashReleaseManifest(attestation) : null;
  if (!manifestDigest) return deny('POLICY_HOLD');
  const compat = await compatibilityFor(repo, pub, release, request.profile, productScope, signing, now);
  if (!compat) return deny('PROFILE_UNQUALIFIED');
  return {
    status: 'candidate', reason: 'ELIGIBLE',
    selected: {
      release,
      manifest_digest: manifestDigest,
      compatibility_sha256: compat.sha256,
      publication_id: pub.publication_id,
      publication_proof_sha256: publicationRecord.github_release_proof_sha256,
      acceptance_sha256: pub.acceptance_sha256,
      rollout: {
        rollout_id: rollout.rollout_id,
        assignment_id: assignment.assignment_id,
        policy_sha256: rollout.rollout_policy_sha256,
        cohort_sha256: rollout.cohort_sha256,
        allocation_epoch: assignment.allocation_epoch,
        authorization_epoch: rollout.authorization_epoch,
        stage: assignment.assigned_stage,
        wave_index: assignment.wave_index,
      },
    },
    rollout_epoch: rollout.authorization_epoch,
  };
}

// metadata応答は16KiB device transport上限に収める。中央assetは1MiBまで
// 保存し得るため、返却前に直列化サイズを再検査してfail-closedにする。
function boundResponse(value) {
  const text = canonical(value);
  check(new TextEncoder().encode(text).length <= AUTO_LIMITS.input_bytes, 409, 'METADATA_TOO_LARGE');
  return value;
}

/** POST /v3/mcs/releases/metadata: release_id/profile_sha256/kindへ束縛した既存metadataを返す。 */
export async function metadataRelease(body, { repo, s, auth, now, signing }) {
  const request = parseAutoInput(body, { definition: 'MetadataRequest' });
  const scope = request.scope;
  check(scopeMatches(scope, s) && scope.device_id === auth.device, 403, 'SCOPE_DENIED');
  check(realmBound(scope, auth.credential), 403, 'SCOPE_DENIED');
  const enrollment = await repo.one(s.tenant,
    'SELECT * FROM mcs_auto_enrollments WHERE tenant_id=? AND installation_id=? AND device_id=? AND realm_epoch=?',
    [scope.installation, scope.device_id, scope.realm_epoch]);
  check(enrollment && enrollment.state === 'active' && enrollment.product === 'hermes-mcs'
    && enrollment.environment === scope.environment && enrollment.stream_id === scope.stream_id, 404, 'ENROLLMENT_NOT_FOUND');
  // metadataは登録済みpublicationの不変証拠。scopeはenrollment正本のtrust_domainへ束縛する。
  const pub = await repo.db.prepare(
    `SELECT * FROM mcs_auto_publications WHERE core_digest=? AND product='hermes-mcs' AND trust_domain=? AND environment=? AND stream_id=? AND phase='registered'`)
    .bind(request.release_id, enrollment.trust_domain, scope.environment, scope.stream_id).first();
  check(pub, 404, 'RELEASE_NOT_FOUND');
  if (request.kind === 'attestation') {
    const value = await assetJson(repo, pub.publication_id, 'release-attestation.initial.json');
    check(value && typeof value === 'object' && !Array.isArray(value), 404, 'METADATA_NOT_FOUND');
    return boundResponse(value);
  }
  const productScope = { product: 'hermes-mcs', environment: pub.environment, trust_domain: pub.trust_domain, stream_id: pub.stream_id };
  const release = await releaseRef(await assetJson(repo, pub.publication_id, 'release-core.json'), pub);
  const bytes = await assetJson(repo, pub.publication_id, 'compatibility.json');
  check(Array.isArray(bytes), 404, 'METADATA_NOT_FOUND');
  for (const envelope of bytes) {
    const payload = await verifyAutoEnvelope(envelope, {
      purpose: 'mcs-auto-compatibility-v3', pins: signing.pins, now,
      expected: { schema_version: 'mcs.compatibility.v3' },
    });
    if (canonical(payload.scope) !== canonical(productScope)) continue;
    if (payload.target.release_id !== request.release_id) continue;
    if (payload.profile.profile_sha256 !== request.profile_sha256) continue;
    return boundResponse(envelope);
  }
  throw new HttpError(404, 'METADATA_NOT_FOUND');
}

// ---- C6 start: 3相signing CAS (reserve→sign→commit) ----
// 仕様§start: A.reserveで全bindingを1 guardに固定しsigning_reserved行だけ作る。
// grantは返さない。B.transaction外で署名。C.commitで現状態を再検証した上で
// exact signed envelopeを保存してgrant_issuedへ。C負け時は未発行のまま
// released_prestartへ閉じ、署名済みbytesを許可済みとして返さない(AT109)。
const GRANT_TTL_MS = 30000;
const UNRESOLVED_SQL = AUTO_UNRESOLVED_PHASES.map(p => `'${p}'`).join(',');

// enrollment/consentの有効性をStartRequestの値へ束縛する。失敗時はnullでなくreason。
async function startConsentGate(enrollment, request, profile, now) {
  if (enrollment.state !== 'active') return 'POLICY_HOLD';
  if (enrollment.profile_sha256 !== profile.profile_sha256 || !enrollment.profile_raw) return 'PROFILE_UNQUALIFIED';
  if (enrollment.expires_at !== null && enrollment.expires_at <= now) return 'POLICY_HOLD';
  if (enrollment.local_consent_epoch !== request.local_consent_epoch
    || enrollment.central_policy_epoch !== request.policy_epoch) return 'POLICY_HOLD';
  if (enrollment.consent_id !== request.consent_id || !enrollment.consent_sha256) return 'POLICY_HOLD';
  const consent = standingConsent(enrollment);
  if (!consent || consent.enabled !== true || consent.expires_at <= now) return 'POLICY_HOLD';
  if (consent.consent_id !== request.consent_id || consent.allowed_class !== 'code-only-compatible') return 'POLICY_HOLD';
  if (canonical(consent.scope) !== canonical(request.scope)) return 'POLICY_HOLD';
  if (canonical(consent.profile) !== canonical(profile)) return 'PROFILE_UNQUALIFIED';
  if (consent.local_consent_epoch !== request.local_consent_epoch || consent.policy_epoch !== request.policy_epoch) return 'POLICY_HOLD';
  if (await hashAutoV3('standing-consent', consent) !== enrollment.consent_sha256) return 'POLICY_HOLD';
  return null;
}

// reserve/CAS両commitで共通の現状態guard。評価〜commit間のpause/撤回/epoch進行を
// TOCTOUなく排除するため、署名に使った全bindingをSQL条件として再掲する。
// ここには状態の再検証だけを置き、重複・slot・並行数はphase A専用のguardで別に足す
// (phase Cでは自分のsigning_reserved行が既に存在するため、それらを再要求すると必ず負ける)。
function startStateGuard({ tenant, device, installation, scope, request, enrollment, rollout, assignment, pub, policy, now, attemptKey }) {
  const sql = [
    `EXISTS(SELECT 1 FROM mcs_auto_enrollments WHERE tenant_id=? AND installation_id=? AND device_id=? AND realm_epoch=?
       AND state='active' AND product='hermes-mcs' AND environment=? AND stream_id=? AND trust_domain=?
       AND consent_id=? AND consent_sha256 IS NOT NULL
       AND local_consent_epoch=? AND central_policy_epoch=?
       AND (expires_at IS NULL OR expires_at>?))`,
    `EXISTS(SELECT 1 FROM mcs_rollouts WHERE rollout_id=? AND status='active' AND cohort_sealed=1
       AND authorization_epoch=? AND target_release_id=? AND publication_id=?)`,
    `EXISTS(SELECT 1 FROM mcs_rollout_assignments WHERE rollout_id=? AND tenant_id=? AND installation_id=? AND device_id=?
       AND profile_sha256=? AND assignment_id=? AND allocation_epoch=? AND assigned_stage=? AND wave_index=?
       AND target_release_id=? AND status='assigned' AND (start_by IS NULL OR start_by>?))`,
    `EXISTS(SELECT 1 FROM mcs_rollout_waves WHERE rollout_id=? AND stage=? AND wave_index=? AND state='active')`,
    `EXISTS(SELECT 1 FROM mcs_auto_publications WHERE publication_id=? AND phase='registered'
       AND product='hermes-mcs' AND trust_domain=? AND environment=? AND stream_id=?)`,
    `EXISTS(SELECT 1 FROM mcs_auto_policy_versions WHERE policy_id=? AND policy_revision=? AND policy_sha256=? AND active=1
       AND valid_from<=? AND (valid_until IS NULL OR valid_until>?))`,
  ];
  const args = [
    tenant, installation, device, scope.realm_epoch, scope.environment, scope.stream_id, enrollment.trust_domain,
    request.consent_id, request.local_consent_epoch, request.policy_epoch, now,
    rollout.rollout_id, request.rollout_epoch, rollout.target_release_id, pub.publication_id,
    rollout.rollout_id, tenant, installation, device, request.preflight.profile_sha256,
    assignment.assignment_id, assignment.allocation_epoch, assignment.assigned_stage, assignment.wave_index,
    rollout.target_release_id, now,
    rollout.rollout_id, assignment.assigned_stage, assignment.wave_index,
    pub.publication_id, enrollment.trust_domain, scope.environment, scope.stream_id,
    policy.policy_id, policy.policy_revision, rollout.rollout_policy_sha256, now, now,
  ];
  return { sql: sql.join(' AND '), args };
}

// phase A専用: 他family/auto未解決・slot・重複・並行上限を1 guardへ束ねる。
function startReserveGuard(tenant, device, scope, request, policy) {
  const conflict = deviceConflictGuard(tenant, device);
  const slot = slotFreeGuard(tenant, scope.environment);
  const sql = [
    conflict.sql, slot.sql,
    `NOT EXISTS(SELECT 1 FROM mcs_auto_start_requests WHERE tenant_id=? AND device_id=? AND (request_id=? OR operation_id=?))`,
    `NOT EXISTS(SELECT 1 FROM mcs_auto_operations WHERE tenant_id=? AND device_id=? AND operation_id=?)`,
    `NOT EXISTS(SELECT 1 FROM mcs_auto_attempts WHERE tenant_id=? AND installation_id=? AND device_id=? AND attempt_key=?)`,
    // max_parallel_per_tenant(=1): 同tenantの未解決auto operationを許さない(自分の行は未挿入)。
    `NOT EXISTS(SELECT 1 FROM mcs_auto_operations WHERE tenant_id=? AND phase IN (${UNRESOLVED_SQL}))`,
    // max_parallel_devices: 全campaign共通の未解決数をpolicy上限未満に保つ。
    `(SELECT count(*) FROM mcs_auto_operations WHERE phase IN (${UNRESOLVED_SQL})) < ?`,
  ];
  const args = [
    ...conflict.args, ...slot.args,
    tenant, device, request.request_id, request.operation_id,
    tenant, device, request.operation_id,
    tenant, scope.installation, device, request.attempt_key,
    tenant,
    policy.max_parallel_devices,
  ];
  return { sql: sql.join(' AND '), args };
}

/** POST /v3/mcs/releases/start: StartRequestを検証し署名StartGrantを発行する。 */
export async function startRelease(body, { repo, s, auth, now, signing }) {
  const request = parseAutoInput(body, { definition: 'StartRequest' });
  const scope = request.scope;
  check(scopeMatches(scope, s) && scope.device_id === auth.device, 403, 'SCOPE_DENIED');
  check(realmBound(scope, auth.credential), 403, 'SCOPE_DENIED');
  const requestSha = await hashAutoV3('start-request', request);
  const stored = () => repo.one(s.tenant,
    'SELECT * FROM mcs_auto_start_requests WHERE tenant_id=? AND device_id=? AND request_id=?',
    [auth.device, request.request_id]);
  const prior = await stored();
  if (prior) {
    check(prior.request_sha256 === requestSha, 409, 'START_CONFLICT');
    check(prior.grant_raw, 409, 'START_PENDING');
    return validateAutoValue(strictJSON(prior.grant_raw, AUTO_LIMITS.depth), { definition: 'SignedEnvelope' });
  }
  const enrollment = await repo.one(s.tenant,
    'SELECT * FROM mcs_auto_enrollments WHERE tenant_id=? AND installation_id=? AND device_id=? AND realm_epoch=?',
    [scope.installation, scope.device_id, scope.realm_epoch]);
  check(enrollment && enrollment.state === 'active' && enrollmentMatchesScope(enrollment, scope)
    && enrollment.product === 'hermes-mcs', 404, 'ENROLLMENT_NOT_FOUND');
  check(typeof enrollment.profile_raw === 'string' && enrollment.profile_raw.length > 0, 409, 'PROFILE_MISMATCH');
  const profile = validateAutoValue(strictJSON(enrollment.profile_raw, AUTO_LIMITS.depth), { definition: 'Profile' });
  check(profile.profile_sha256 === request.preflight.profile_sha256, 409, 'PROFILE_MISMATCH');
  const consentReason = await startConsentGate(enrollment, request, profile, now);
  check(consentReason === null, 409, consentReason || 'POLICY_HOLD');
  const consent = standingConsent(enrollment);

  // publication/release/manifest/compatibilityの再計算照合(SEM17)。
  const pub = await repo.db.prepare(
    `SELECT * FROM mcs_auto_publications WHERE publication_id=? AND phase='registered'
     AND product='hermes-mcs' AND trust_domain=? AND environment=? AND stream_id=?`)
    .bind(request.publication_id, enrollment.trust_domain, scope.environment, scope.stream_id).first();
  check(pub, 404, 'RELEASE_NOT_FOUND');
  const core = await assetJson(repo, pub.publication_id, 'release-core.json');
  const release = await releaseRef(core, pub);
  const attestation = attestationPayload(await assetJson(repo, pub.publication_id, 'release-attestation.initial.json'));
  const manifestDigest = attestation ? await hashReleaseManifest(attestation) : null;
  check(manifestDigest !== null && manifestDigest === request.manifest_digest, 409, 'BINDING_MISMATCH');
  const productScope = { product: 'hermes-mcs', environment: pub.environment, trust_domain: pub.trust_domain, stream_id: pub.stream_id };
  const compat = await compatibilityFor(repo, pub, release, profile, productScope, signing, now);
  check(compat !== null && compat.sha256 === request.compatibility_sha256, 409, 'BINDING_MISMATCH');
  check(await hashAutoV3('prepared-public', request.preflight) === request.preflight_sha256, 409, 'PREFLIGHT_MISMATCH');
  check(canonical(request.preflight.target_release) === canonical(release)
    && request.preflight.profile_sha256 === profile.profile_sha256
    && request.preflight.control_closure_sha256 === profile.control_closure_sha256
    && canonical(request.preflight.rollout) === canonical(request.rollout), 409, 'PREFLIGHT_MISMATCH');

  // attempt_keyは端末申告を信用せず中央で再計算して束縛する(AT094)。
  const attemptKey = await hashAutoV3('automatic-attempt', {
    scope, source_target_commit: release.source_commit, profile_sha256: profile.profile_sha256,
    config_contract_sha256: request.preflight.config_contract_sha256,
    data_contract_sha256: request.preflight.data_contract_sha256,
  });
  check(attemptKey === request.attempt_key, 409, 'ATTEMPT_MISMATCH');
  check(await repo.one(s.tenant,
    'SELECT attempt_key FROM mcs_auto_attempts WHERE tenant_id=? AND installation_id=? AND device_id=? AND attempt_key=?',
    [scope.installation, auth.device, attemptKey]) === null, 409, 'ATTEMPT_CONSUMED');

  // rollout/assignment/waveの現在状態とRolloutBinding全項目を照合する。
  const rollout = await repo.db.prepare(
    `SELECT * FROM mcs_rollouts WHERE rollout_id=? AND status='active' AND cohort_sealed=1
     AND product='hermes-mcs' AND trust_domain=? AND environment=? AND stream_id=?`)
    .bind(request.rollout.rollout_id, enrollment.trust_domain, scope.environment, scope.stream_id).first();
  check(rollout, 409, 'ROLLOUT_NOT_FOUND');
  check(rollout.authorization_epoch === request.rollout_epoch
    && request.rollout.authorization_epoch === request.rollout_epoch, 409, 'EPOCH_MISMATCH');
  const { policy } = await activePolicy(repo, rollout, now);
  const assignment = await repo.db.prepare(
    `SELECT * FROM mcs_rollout_assignments WHERE rollout_id=? AND tenant_id=? AND installation_id=? AND device_id=? AND profile_sha256=?`)
    .bind(rollout.rollout_id, s.tenant, scope.installation, auth.device, profile.profile_sha256).first();
  check(assignment && (assignment.status === 'assigned'
    || (assignment.status === 'in_progress' && assignment.current_operation_id === request.operation_id)), 409, 'ASSIGNMENT_MISMATCH');
  check(assignment.assignment_id === request.rollout.assignment_id
    && assignment.allocation_epoch === request.rollout.allocation_epoch
    && assignment.assigned_stage === request.rollout.stage
    && assignment.wave_index === request.rollout.wave_index
    && rollout.cohort_sha256 === request.rollout.cohort_sha256
    && rollout.rollout_policy_sha256 === request.rollout.policy_sha256
    && assignment.target_release_id === release.release_id
    && rollout.target_release_id === release.release_id
    && rollout.publication_id === pub.publication_id
    && (assignment.start_by === null || assignment.start_by > now), 409, 'BINDING_MISMATCH');
  const wave = await repo.db.prepare(
    'SELECT state FROM mcs_rollout_waves WHERE rollout_id=? AND stage=? AND wave_index=?')
    .bind(rollout.rollout_id, assignment.assigned_stage, assignment.wave_index).first();
  check(wave && wave.state === 'active', 409, 'WAVE_INACTIVE');

  // grant時刻: issued<=not_before<expires、TTL<=30秒、window/consent/enrollment期限以内(SEM18)。
  check(request.window.starts_at <= now && now < request.window.ends_at, 409, 'WINDOW_CLOSED');
  const expiresAt = Math.min(now + GRANT_TTL_MS, request.window.ends_at, consent.expires_at,
    enrollment.expires_at ?? Number.MAX_SAFE_INTEGER);
  check(now < expiresAt, 409, 'WINDOW_CLOSED');

  const stateG = startStateGuard({ tenant: s.tenant, device: auth.device, installation: scope.installation,
    scope, request, enrollment, rollout, assignment, pub, policy, now, attemptKey });
  const reserveG = startReserveGuard(s.tenant, auth.device, scope, request, policy);
  const guard = { sql: `${stateG.sql} AND ${reserveG.sql}`, args: [...stateG.args, ...reserveG.args] };
  const grantId = await derivedUuid('start-grant-id', { request_id: request.request_id, operation_id: request.operation_id });
  const writes = [
    [`INSERT INTO mcs_auto_start_requests(tenant_id,device_id,request_id,operation_id,request_raw,request_sha256,created_at)
      SELECT ?,?,?,?,?,?,? WHERE $COMMIT`,
      [s.tenant, auth.device, request.request_id, request.operation_id,
        canonicalAuto(request, { definition: 'StartRequest' }), requestSha, now]],
    [`INSERT INTO mcs_auto_operations(tenant_id,device_id,operation_id,product,trust_domain,environment,stream_id,
      installation_id,realm_epoch,assignment_id,rollout_id,assigned_stage,target_release_id,request_hash,
      start_request_id,grant_id,phase,slot_held,execution_revision,prepare_nonce,revision,created_at,updated_at)
      SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'signing_reserved',1,?,?,1,?,? WHERE $COMMIT`,
      [s.tenant, auth.device, request.operation_id, 'hermes-mcs', enrollment.trust_domain, scope.environment, scope.stream_id,
        scope.installation, scope.realm_epoch, assignment.assignment_id, rollout.rollout_id, assignment.assigned_stage,
        release.release_id, requestSha, request.request_id, grantId,
        request.preflight.execution_revision, request.preflight.prepare_nonce, now, now]],
    [`INSERT INTO mcs_auto_attempts(tenant_id,installation_id,device_id,attempt_key,operation_id,target_release_id,
      profile_sha256,source_schema,target_schema,data_contract_sha256,config_contract_sha256,state,reserved_at)
      SELECT ?,?,?,?,?,?,?,?,?,?,?,'reserved',? WHERE $COMMIT`,
      [s.tenant, scope.installation, auth.device, attemptKey, request.operation_id, release.release_id,
        profile.profile_sha256, String(request.preflight.installed_schema), String(core.schema.target),
        request.preflight.data_contract_sha256, request.preflight.config_contract_sha256, now]],
    slotInsert(s.tenant, scope.environment, request.operation_id, auth.device),
  ];
  try {
    await repo.commit(s.tenant, autoAttemptId(), now, 'start_reserve', guard.sql, guard.args, writes,
      { auth, audit: { action: 'MCS_AUTO_START_RESERVE', resource: auth.device } });
  } catch (error) {
    const row = await stored();
    if (row) {
      check(row.request_sha256 === requestSha, 409, 'START_CONFLICT');
      check(row.grant_raw, 409, 'START_PENDING');
      return validateAutoValue(strictJSON(row.grant_raw, AUTO_LIMITS.depth), { definition: 'SignedEnvelope' });
    }
    throw error;
  }

  // Phase B: durable予約確定後にだけ署名する。署名失敗はfail-closedで予約を残す。
  const grant = {
    schema_version: 'mcs.start-grant.v3', grant_id: grantId, start_request_id: request.request_id,
    request_nonce: request.request_nonce, operation_id: request.operation_id, scope,
    target: release, consent_id: request.consent_id, local_consent_epoch: request.local_consent_epoch,
    policy_epoch: request.policy_epoch, rollout_epoch: request.rollout_epoch,
    publication_id: pub.publication_id, manifest_digest: request.manifest_digest,
    compatibility_sha256: request.compatibility_sha256,
    profile_sha256: profile.profile_sha256, control_closure_sha256: profile.control_closure_sha256,
    prepare_nonce: request.preflight.prepare_nonce, execution_revision: request.preflight.execution_revision,
    runtime_generation: request.preflight.runtime_generation, boot_id: request.preflight.boot_id,
    preflight_sha256: request.preflight_sha256, attempt_key: request.attempt_key,
    window: request.window, issued_at: now, not_before: now, expires_at: expiresAt, rollout: request.rollout,
  };
  validateAutoValue(grant, { definition: 'StartGrant' });
  const envelope = await signAutoPayload(grant, { purpose: 'mcs-auto-grant-v3', ...signing, now });
  const grantRaw = canonical(envelope);
  const grantSha = await digest(grantRaw);

  // Phase C: 現状態を再検証するguard付きでgrant_issuedへCAS。負けたら未発行を確定して閉じる。
  // stateGuardは全bindingの現状態を再掲し、CAS条件として自分のsigning_reserved行の
  // 存続だけを追加する(重複/slot/並行guardはphase Aで確保済みのため再要求しない)。
  const casG = startStateGuard({ tenant: s.tenant, device: auth.device, installation: scope.installation,
    scope, request, enrollment, rollout, assignment, pub, policy, now, attemptKey });
  const casGuard = `${casG.sql}
    AND EXISTS(SELECT 1 FROM mcs_auto_operations WHERE tenant_id=? AND device_id=? AND operation_id=? AND phase='signing_reserved')
    AND EXISTS(SELECT 1 FROM mcs_auto_attempts WHERE tenant_id=? AND installation_id=? AND device_id=? AND attempt_key=? AND state='reserved')`;
  const casArgs = [...casG.args, s.tenant, auth.device, request.operation_id,
    s.tenant, scope.installation, auth.device, attemptKey];
  const casWrites = [
    [`UPDATE mcs_auto_operations SET phase='grant_issued',grant_envelope=?,issued_at=?,expires_at=?,grant_sha256=?,revision=revision+1,updated_at=$NOW
      WHERE tenant_id=? AND device_id=? AND operation_id=? AND phase='signing_reserved' AND $COMMIT`,
      [grantRaw, now, expiresAt, grantSha, s.tenant, auth.device, request.operation_id]],
    [`UPDATE mcs_auto_start_requests SET grant_raw=?,response_sha256=? WHERE tenant_id=? AND device_id=? AND request_id=? AND $COMMIT`,
      [grantRaw, grantSha, s.tenant, auth.device, request.request_id]],
    [`UPDATE mcs_rollout_assignments SET status='in_progress',current_operation_id=? WHERE rollout_id=? AND tenant_id=? AND installation_id=? AND device_id=? AND profile_sha256=? AND status='assigned' AND $COMMIT`,
      [request.operation_id, rollout.rollout_id, s.tenant, scope.installation, auth.device, profile.profile_sha256]],
  ];
  try {
    await repo.commit(s.tenant, autoAttemptId(), now, 'start_commit', casGuard, casArgs, casWrites,
      { auth, audit: { action: 'MCS_AUTO_START_COMMIT', resource: auth.device } });
  } catch (error) {
    // 署名済みだが未commit: grantを返さず、signing_reservedのまま残った予約を
    // released_prestart+slot解放+attempt終端で閉じる(失敗してもreconcilerが拾う)。
    try {
      await repo.commit(s.tenant, autoAttemptId(), now, 'start_release',
        `EXISTS(SELECT 1 FROM mcs_auto_operations WHERE tenant_id=? AND device_id=? AND operation_id=? AND phase='signing_reserved')`,
        [s.tenant, auth.device, request.operation_id],
        [
          [`UPDATE mcs_auto_operations SET phase='released_prestart',slot_held=0,revision=revision+1,updated_at=$NOW
            WHERE tenant_id=? AND device_id=? AND operation_id=? AND phase='signing_reserved' AND $COMMIT`,
            [s.tenant, auth.device, request.operation_id]],
          slotRelease(s.tenant, scope.environment, request.operation_id),
          [`UPDATE mcs_auto_attempts SET state='terminal',terminal_at=? WHERE tenant_id=? AND installation_id=? AND device_id=? AND attempt_key=? AND state='reserved' AND $COMMIT`,
            [now, s.tenant, scope.installation, auth.device, attemptKey]],
        ], { auth, audit: { action: 'MCS_AUTO_START_RELEASE', resource: auth.device } });
    } catch { /* reconcilerが未解決予約を回収する */ }
    throw error;
  }
  return envelope;
}

/** POST /v3/mcs/releases/select: scope/consent/rollout束縛の署名Offerを発行する。 */
export async function selectRelease(body, { repo, s, auth, now, signing }) {
  const request = parseAutoInput(body, { definition: 'SelectionRequest' });
  const scope = request.scope;
  check(scopeMatches(scope, s) && scope.device_id === auth.device, 403, 'SCOPE_DENIED');
  check(realmBound(scope, auth.credential), 403, 'SCOPE_DENIED');
  const requestSha = await hashAutoV3('selection-request', request);
  const stored = () => repo.one(s.tenant,
    'SELECT * FROM mcs_auto_select_requests WHERE tenant_id=? AND device_id=? AND request_id=?',
    [auth.device, request.request_id]);
  const prior = await stored();
  if (prior) {
    check(prior.request_sha256 === requestSha, 409, 'SELECT_CONFLICT');
    return validateAutoValue(strictJSON(prior.response_raw, AUTO_LIMITS.depth), { definition: 'SignedEnvelope' });
  }
  const enrollment = await repo.one(s.tenant,
    'SELECT * FROM mcs_auto_enrollments WHERE tenant_id=? AND installation_id=? AND device_id=? AND realm_epoch=?',
    [scope.installation, scope.device_id, scope.realm_epoch]);
  const matched = enrollmentMatchesScope(enrollment, scope);
  const gate = matched ? await consentGate(request, enrollment, now) : 'POLICY_HOLD';
  const trust = matched ? { trust_domain: enrollment.trust_domain, environment: enrollment.environment, stream_id: enrollment.stream_id } : null;
  const rollout = trust ? await rolloutRow(repo, trust) : null;
  let decision;
  if (gate !== null) {
    decision = { status: 'none', reason: gate, selected: null,
      rollout_epoch: rollout ? rollout.authorization_epoch : (trust ? await latestRolloutEpoch(repo, trust) : 1) };
  } else if (!rollout) {
    decision = { status: 'none', reason: 'NO_NEW_RELEASE', selected: null,
      rollout_epoch: await latestRolloutEpoch(repo, trust) };
  } else if (rollout.cohort_sealed !== 1) {
    decision = { status: 'none', reason: 'COHORT_WAIT', selected: null, rollout_epoch: rollout.authorization_epoch };
  } else {
    decision = await candidateOffer(repo, s, auth, request, rollout, signing, now);
  }
  const offer = {
    schema_version: 'mcs.offer.v3', request_id: request.request_id, request_nonce: request.request_nonce,
    scope, profile_sha256: request.profile.profile_sha256, rollout_epoch: decision.rollout_epoch,
    status: decision.status, reason: decision.reason, selected: decision.selected,
    issued_at: now, not_before: now, expires_at: now + OFFER_TTL_MS,
  };
  validateAutoValue(offer, { definition: 'Offer' });
  check(offer.status === 'candidate' ? offer.reason === 'ELIGIBLE' : NONE_REASONS.has(offer.reason), 500, 'OFFER_INVALID');
  const envelope = await signAutoPayload(offer, { purpose: 'mcs-auto-offer-v3', ...signing, now });
  // candidate発行時は署名直前のrollout状態(epoch/stage/seal)もguardへ含め、
  // 評価後のpause/advanceで陳腐化したOfferを保存しない。
  let guard = `NOT EXISTS(SELECT 1 FROM mcs_auto_select_requests WHERE tenant_id=? AND device_id=? AND request_id=?)`;
  const guardArgs = [s.tenant, auth.device, request.request_id];
  if (decision.status === 'candidate' && rollout) {
    guard += ` AND EXISTS(SELECT 1 FROM mcs_rollouts WHERE rollout_id=? AND status='active' AND current_stage=? AND authorization_epoch=? AND cohort_sealed=1)`;
    guardArgs.push(rollout.rollout_id, rollout.current_stage, rollout.authorization_epoch);
  }
  const writes = [
    [`INSERT INTO mcs_auto_select_requests(tenant_id,device_id,request_id,request_raw,request_sha256,response_raw,created_at)
      SELECT ?,?,?,?,?,?,? WHERE $COMMIT`,
      [s.tenant, auth.device, request.request_id, canonicalAuto(request, { definition: 'SelectionRequest' }), requestSha, canonical(envelope), now]],
  ];
  try {
    await repo.commit(s.tenant, autoAttemptId(), now, 'select_offer', guard, guardArgs, writes,
      { auth, audit: { action: 'MCS_AUTO_SELECT', resource: auth.device } });
  } catch (error) {
    const row = await stored();
    if (row) {
      check(row.request_sha256 === requestSha, 409, 'SELECT_CONFLICT');
      return validateAutoValue(strictJSON(row.response_raw, AUTO_LIMITS.depth), { definition: 'SignedEnvelope' });
    }
    throw error;
  }
  return envelope;
}
