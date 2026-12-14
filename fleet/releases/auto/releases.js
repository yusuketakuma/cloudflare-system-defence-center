import { HttpError, strictJSON, digest } from '../../../src/security.js';
import { canonical } from '../../support/contracts.js';
import { hashReleaseCore, hashReleaseManifest } from '../contracts.js';
import { AUTO_LIMITS, hashAutoV3, parseAutoInput, canonicalAuto, validateAutoValue } from './contracts.js';
import { signAutoPayload, verifyAutoEnvelope } from './signatures.js';
import { autoAttemptId, deviceConflictGuard, slotFreeGuard, slotInsert, slotRelease, AUTO_UNRESOLVED_PHASES } from './repository.js';
import { activePolicy } from './rollout.js';
import { derivedUuid } from './consent.js';
import { Sha256, objectBytes } from './artifact-store.js';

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

// tenant_canary_soak_ms: 同tenant・同profileのcanary(device_rank最小のassignment)が
// verifiedかつ連続healthy_since+soak経過するまで、非canary assignmentのselect/startを
// 開かない(08_STAGED_ROLLOUT: 残端末へ60分観測前に広げない)。canary自身・soak未設定は通す。
// devices認証層を通らない単体試験からも検証できるようexportする。
export async function canarySoakReady(repo, assignment, soakMs, now) {
  if (!soakMs) return true;
  const canary = await repo.db.prepare(
    `SELECT a.assignment_id,a.tenant_id,a.device_id,a.status,a.current_operation_id
       FROM mcs_rollout_assignments a
       JOIN mcs_rollout_devices d ON d.rollout_id=a.rollout_id AND d.tenant_id=a.tenant_id
         AND d.installation_id=a.installation_id AND d.device_id=a.device_id
      WHERE a.rollout_id=? AND a.tenant_id=? AND a.profile_sha256=? AND a.assigned_stage=?
      ORDER BY d.device_rank LIMIT 1`)
    .bind(assignment.rollout_id, assignment.tenant_id, assignment.profile_sha256, assignment.assigned_stage).first();
  if (!canary || canary.assignment_id === assignment.assignment_id) return true;
  if (canary.status !== 'completed' || !canary.current_operation_id) return false;
  const head = await repo.db.prepare(
    'SELECT healthy_since FROM mcs_auto_health_heads WHERE tenant_id=? AND device_id=? AND operation_id=?')
    .bind(canary.tenant_id, canary.device_id, canary.current_operation_id).first();
  return head !== null && head.healthy_since !== null && head.healthy_since + soakMs <= now;
}

async function candidateOffer(repo, s, auth, request, rollout, signing, now) {
  const productScope = { product: 'hermes-mcs', environment: rollout.environment, trust_domain: rollout.trust_domain, stream_id: rollout.stream_id };
  const profileSha = request.profile.profile_sha256;
  const deny = reason => ({ status: 'none', reason, selected: null, rollout_epoch: rollout.authorization_epoch });
  if (!STAGE_ORDER.includes(rollout.current_stage)) return deny('COHORT_WAIT');
  let policy = null;
  try { policy = (await activePolicy(repo, rollout, now)).policy; }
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
  if (!await canarySoakReady(repo, assignment, policy?.tenant_canary_soak_ms, now)) return deny('COHORT_WAIT');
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

// durable dedupe行のreplay。grant_raw未保存の行は「処理中」か「終端済みでgrant不成立」の
// どちらかなので、operationがreleased_prestart/cancelledなら新request_idを促すconflictを返す。
// さもないければSTART_PENDINGでin-flightを示す(孤児はreconcileOrphanedStartsが終端化する)。
async function replayStart(repo, tenant, device, row, requestSha) {
  check(row.request_sha256 === requestSha, 409, 'START_CONFLICT');
  if (!row.grant_raw) {
    const dead = await operationFor(repo, tenant, device, row.operation_id);
    check(!(dead && (dead.phase === 'released_prestart' || dead.phase === 'cancelled')), 409, 'START_CONFLICT');
  }
  check(row.grant_raw, 409, 'START_PENDING');
  return validateAutoValue(strictJSON(row.grant_raw, AUTO_LIMITS.depth), { definition: 'SignedEnvelope' });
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
  if (prior) return replayStart(repo, s.tenant, auth.device, prior, requestSha);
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
  // SEM08/AT019: suspended中はgrant禁止。fresh経路のみ照合し、発行済み応答の
  // 再配送(replayStart)は開放のまま。record欠落・破損もfail-closedで拒否する
  // (select経路releases.jsのdenyと同じPOLICY_HOLDコード)。
  const pubRecordRow = await repo.db.prepare(
    'SELECT record_raw FROM mcs_auto_publication_records WHERE publication_id=?').bind(pub.publication_id).first();
  let pubSuspended = true;
  try { pubSuspended = !pubRecordRow || JSON.parse(pubRecordRow.record_raw).suspended === true; }
  catch { /* fail-closed */ }
  check(!pubSuspended, 409, 'POLICY_HOLD');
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
  // 同一operation replayはrequest_id dedupe(startReserveGuard)が先に処理するため、
  // ここに届くのは未開始の新規startのみ。in_progress分岐は到達不能。
  check(assignment && assignment.status === 'assigned', 409, 'ASSIGNMENT_MISMATCH');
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
  check(await canarySoakReady(repo, assignment, policy.tenant_canary_soak_ms, now), 409, 'CANARY_SOAK');

  // grant時刻: issued<=not_before<expires、TTL<=30秒、window/consent/enrollment期限以内(SEM18)。
  // request.windowは端末の自己申告(consent.windowsとの整合は端末側のconsent実施が担う)。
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
    if (row) return replayStart(repo, s.tenant, auth.device, row, requestSha);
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

// 自前で発行・保存したenvelopeのpayloadを束縛読取りする。署名検証は発行時に
// 済んでいるため、期限切れgrantの観測(result/status/health)でもpayloadを読める。
function envelopePayload(value) {
  if (!value || typeof value !== 'object' || typeof value.payload !== 'string') return null;
  try {
    const b64 = value.payload.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - value.payload.length % 4) % 4);
    return strictJSON(new TextDecoder('utf-8', { fatal: true }).decode(
      Uint8Array.from(atob(b64), c => c.charCodeAt(0))), AUTO_LIMITS.depth);
  } catch { return null; }
}

const operationFor = (repo, tenant, device, operationId) => repo.one(tenant,
  'SELECT * FROM mcs_auto_operations WHERE tenant_id=? AND device_id=? AND operation_id=?', [device, operationId]);
const ACK_TTL_MS = 60000;

// kind別の観測objectをoperationへ束縛して解決する。見つからなければnull。
async function statusObject(repo, op, kind, objectId) {
  if (kind === 'start') {
    if (!op.grant_id || op.grant_id !== objectId) return null;
    return { object_sha256: op.grant_sha256 };
  }
  if (kind === 'prestart_abort') {
    const row = await repo.one(op.tenant_id,
      'SELECT request_id,receipt_sha256 FROM mcs_auto_abort_receipts WHERE tenant_id=? AND device_id=? AND operation_id=?',
      [op.device_id, op.operation_id]);
    if (!row || row.request_id !== objectId) return null;
    return { object_sha256: row.receipt_sha256 };
  }
  const row = await repo.one(op.tenant_id,
    'SELECT report_id,report_sha256 FROM mcs_auto_outcomes WHERE tenant_id=? AND device_id=? AND operation_id=? ORDER BY report_sequence LIMIT 1',
    [op.device_id, op.operation_id]);
  if (!row || row.report_id !== objectId) return null;
  return { object_sha256: row.report_sha256 };
}

const OP_STATE = { signing_reserved: 'pending', grant_issued: 'granted', started: 'pending',
  reported: 'received', verified: 'received', unknown: 'pending', cancelled: 'cancelled_prestart', released_prestart: 'cancelled_prestart' };

function operationStatusPayload(request, scope, op, kind, object) {
  return {
    schema_version: 'mcs.operation-status.v3', request_id: request.request_id, request_nonce: request.request_nonce,
    scope, operation_id: request.operation_id, kind, object_id: request.object_id,
    object_sha256: object ? object.object_sha256 : null,
    state: op ? OP_STATE[op.phase] : 'not_found',
    issued_at: 0, expires_at: 0,
  };
}

async function signStatus(request, scope, op, kind, object, { signing, now, issuedAt = now }) {
  const payload = operationStatusPayload(request, scope, op, kind, object);
  payload.issued_at = issuedAt; payload.expires_at = issuedAt + ACK_TTL_MS;
  validateAutoValue(payload, { definition: 'OperationStatus' });
  return signAutoPayload(payload, { purpose: 'mcs-auto-status-v3', ...signing, now });
}

/** POST /v3/mcs/releases/status: 保存済みoperation/objectの署名観測を返す(権限を与えない)。 */
export async function statusRelease(body, { repo, s, auth, now, signing }) {
  const request = parseAutoInput(body, { definition: 'StatusRequest' });
  const scope = request.scope;
  check(scopeMatches(scope, s) && scope.device_id === auth.device, 403, 'SCOPE_DENIED');
  check(realmBound(scope, auth.credential), 403, 'SCOPE_DENIED');
  const op = await operationFor(repo, s.tenant, auth.device, request.operation_id);
  const object = op ? await statusObject(repo, op, request.kind, request.object_id) : null;
  return signStatus(request, scope, op && object !== null ? op : null, request.kind,
    op && object !== null ? object : null, { signing, now });
}

/** POST /v3/mcs/releases/cancel-prestart: 未消費予約の取消receiptを記録し署名statusを返す。 */
export async function cancelPrestart(body, { repo, s, auth, now, signing }) {
  const request = parseAutoInput(body, { definition: 'PrestartAbort' });
  const scope = request.scope;
  check(scopeMatches(scope, s) && scope.device_id === auth.device, 403, 'SCOPE_DENIED');
  check(realmBound(scope, auth.credential), 403, 'SCOPE_DENIED');
  const requestSha = await digest(canonicalAuto(request, { definition: 'PrestartAbort' }));
  const stored = () => repo.one(s.tenant,
    'SELECT * FROM mcs_auto_abort_receipts WHERE tenant_id=? AND device_id=? AND request_id=?',
    [auth.device, request.request_id]);
  const prior = await stored();
  if (prior) {
    check(prior.receipt_sha256 === requestSha, 409, 'ABORT_CONFLICT');
    const op = await operationFor(repo, s.tenant, auth.device, request.operation_id);
    return signStatus({ schema_version: 'mcs.status-request.v3', request_id: request.request_id,
      request_nonce: request.request_nonce, scope, operation_id: request.operation_id,
      kind: 'prestart_abort', object_id: request.local_abort_receipt_id }, scope, op, 'prestart_abort',
      { object_sha256: prior.receipt_sha256 }, { signing, now, issuedAt: prior.created_at });
  }
  const op = await operationFor(repo, s.tenant, auth.device, request.operation_id);
  check(op, 404, 'OPERATION_NOT_FOUND');
  check(op.start_request_id === request.start_request_id && op.grant_id === request.grant_id
    && op.prepare_nonce === request.prepare_nonce && op.execution_revision === request.execution_revision, 409, 'BINDING_MISMATCH');
  // SEM21: spent/開始済みは解除不可。signing_reserved/grant_issuedの未消費予約だけをCASする。
  check(op.phase === 'signing_reserved' || op.phase === 'grant_issued', 409, 'ALREADY_STARTED');
  const receiptId = await derivedUuid('abort-receipt', { request_id: request.request_id });
  const guard = `EXISTS(SELECT 1 FROM mcs_auto_operations WHERE tenant_id=? AND device_id=? AND operation_id=?
      AND phase IN ('signing_reserved','grant_issued') AND start_request_id=? AND grant_id=? AND prepare_nonce=? AND execution_revision=?)`;
  const guardArgs = [s.tenant, auth.device, request.operation_id, request.start_request_id, request.grant_id,
    request.prepare_nonce, request.execution_revision];
  const writes = [
    [`INSERT INTO mcs_auto_abort_receipts(tenant_id,device_id,request_id,operation_id,grant_id,prepare_nonce,receipt_id,receipt_raw,receipt_sha256,created_at)
      SELECT ?,?,?,?,?,?,?,?,?,? WHERE $COMMIT`,
      [s.tenant, auth.device, request.request_id, request.operation_id, request.grant_id, request.prepare_nonce,
        receiptId, canonicalAuto(request, { definition: 'PrestartAbort' }), requestSha, now]],
    [`UPDATE mcs_auto_operations SET phase='cancelled',slot_held=0,revision=revision+1,updated_at=$NOW
      WHERE tenant_id=? AND device_id=? AND operation_id=? AND phase IN ('signing_reserved','grant_issued') AND $COMMIT`,
      [s.tenant, auth.device, request.operation_id]],
    slotRelease(s.tenant, scope.environment, request.operation_id),
    [`UPDATE mcs_auto_attempts SET state='terminal',terminal_at=? WHERE tenant_id=? AND installation_id=? AND device_id=? AND operation_id=? AND state='reserved' AND $COMMIT`,
      [now, s.tenant, scope.installation, auth.device, request.operation_id]],
    [`UPDATE mcs_rollout_assignments SET status='assigned',current_operation_id=NULL WHERE rollout_id=? AND tenant_id=? AND installation_id=? AND device_id=? AND current_operation_id=? AND status='in_progress' AND $COMMIT`,
      [op.rollout_id, s.tenant, scope.installation, auth.device, request.operation_id]],
  ];
  try {
    await repo.commit(s.tenant, autoAttemptId(), now, 'prestart_abort', guard, guardArgs, writes,
      { auth, audit: { action: 'MCS_AUTO_PRESTART_ABORT', resource: auth.device } });
  } catch (error) {
    const row = await stored();
    if (row) {
      check(row.receipt_sha256 === requestSha, 409, 'ABORT_CONFLICT');
      const cur = await operationFor(repo, s.tenant, auth.device, request.operation_id);
      return signStatus({ schema_version: 'mcs.status-request.v3', request_id: request.request_id,
        request_nonce: request.request_nonce, scope, operation_id: request.operation_id,
        kind: 'prestart_abort', object_id: request.local_abort_receipt_id }, scope, cur, 'prestart_abort',
        { object_sha256: row.receipt_sha256 }, { signing, now, issuedAt: row.created_at });
    }
    throw error;
  }
  const cancelled = await operationFor(repo, s.tenant, auth.device, request.operation_id);
  return signStatus({ schema_version: 'mcs.status-request.v3', request_id: request.request_id,
    request_nonce: request.request_nonce, scope, operation_id: request.operation_id,
    kind: 'prestart_abort', object_id: request.local_abort_receipt_id }, scope, cancelled, 'prestart_abort',
    { object_sha256: requestSha }, { signing, now });
}

// phase A〜C間の中央crashで残るsigning_reserved孤児を終端化する保守経路。
// cancel-prestartと同じ終端writes(slot解放・attempt終端・assignment復帰)でreleased_prestartへ
// 閉じる。start_requestのgrant_rawはNULLのまま残し、replay側が終端phaseを検出して
// START_CONFLICTを返すため、deviceは新しいrequest_idで再試行できる。
// flag-offでも旧family guardを塞がないようscheduled経路から無条件で呼ぶ。
export async function reconcileOrphanedStarts(repo, tenant, now, { ttlMs = 60000, limit = 100 } = {}) {
  if (!await repo.db.prepare("SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='mcs_auto_operations'").first()) return 0;
  const cutoff = now - ttlMs;
  const orphans = (await repo.db.prepare(
    `SELECT device_id,operation_id,environment,installation_id,rollout_id FROM mcs_auto_operations
     WHERE tenant_id=? AND phase='signing_reserved' AND updated_at<=? ORDER BY updated_at LIMIT ?`)
    .bind(tenant, cutoff, limit).all()).results;
  let swept = 0;
  for (const op of orphans) {
    const guard = `EXISTS(SELECT 1 FROM mcs_auto_operations WHERE tenant_id=? AND device_id=? AND operation_id=?
      AND phase='signing_reserved' AND updated_at<=?)`;
    const writes = [
      [`UPDATE mcs_auto_operations SET phase='released_prestart',slot_held=0,revision=revision+1,updated_at=$NOW
        WHERE tenant_id=? AND device_id=? AND operation_id=? AND phase='signing_reserved' AND $COMMIT`,
        [tenant, op.device_id, op.operation_id]],
      slotRelease(tenant, op.environment, op.operation_id),
      [`UPDATE mcs_auto_attempts SET state='terminal',terminal_at=? WHERE tenant_id=? AND installation_id=? AND device_id=? AND operation_id=? AND state='reserved' AND $COMMIT`,
        [now, tenant, op.installation_id, op.device_id, op.operation_id]],
      [`UPDATE mcs_rollout_assignments SET status='assigned',current_operation_id=NULL WHERE rollout_id=? AND tenant_id=? AND installation_id=? AND device_id=? AND current_operation_id=? AND status='in_progress' AND $COMMIT`,
        [op.rollout_id, tenant, op.installation_id, op.device_id, op.operation_id]],
    ];
    try {
      await repo.commit(tenant, autoAttemptId(), now, 'reconcile_orphan', guard,
        [tenant, op.device_id, op.operation_id, cutoff], writes,
        { audit: { action: 'MCS_AUTO_RECONCILE_ORPHAN', resource: op.device_id } });
      swept++;
    } catch { /* guard負け=走査後に解決済み。残りは次回走査で収束する */ }
  }
  return swept;
}

// 終端phaseのhealth headは契約の結果保持(tenant_contracts.diagnostic_days、既定7日)
// をoperation終端化(updated_at)から超えた時点で削除する。未解決phaseのheadは
// rollout soak/gap判定の証拠なので保持し、slotも持たないためstop/destroyでは書込みを出さない。
export function autoRetentionWrites(s,{mode='expire'}={}) {
  check(['expire','stop','destroy'].includes(mode),400,'CONTRACT_INVALID');
  if(mode!=='expire')return [];
  const unresolved=AUTO_UNRESOLVED_PHASES.map(p=>`'${p}'`).join(',');
  return [[`DELETE FROM mcs_auto_health_heads WHERE tenant_id=? AND $COMMIT
    AND EXISTS(SELECT 1 FROM mcs_auto_operations o WHERE o.tenant_id=mcs_auto_health_heads.tenant_id
      AND o.device_id=mcs_auto_health_heads.device_id AND o.operation_id=mcs_auto_health_heads.operation_id
      AND o.phase NOT IN (${unresolved})
      AND o.updated_at<$NOW-COALESCE((SELECT diagnostic_days FROM tenant_contracts WHERE tenant_id=?),7)*86400000)`,
    [s.tenant,s.tenant]]];
}

// SEM24-26: state/readiness/verified_at/error_codeの整合を強制する。
function outcomeConsistent(o) {
  if (o.state === 'verified') return o.readiness === 'ready' && o.error_code === 'NONE'
    && o.verified_at !== null && o.started_at <= o.verified_at && o.verified_at <= o.observed_at
    && canonical(o.installed) === canonical(o.target)
    && canonical(o.verified_installed) === canonical(o.target);
  if (o.state === 'unknown') return o.readiness === 'unknown' && o.verified_at === null && o.error_code !== 'NONE';
  return o.state === 'cancelled_no_effect' && o.readiness === 'not_started'
    && o.error_code === 'NO_EFFECT_CONFIRMED' && o.verified_at === null;
}

/** POST /v3/mcs/releases/result: Outcomeを検証・記録し署名OutcomeAckを返す。 */
export async function resultRelease(body, { repo, s, auth, now, signing }) {
  const outcome = parseAutoInput(body, { definition: 'Outcome' });
  const scope = outcome.scope;
  check(scopeMatches(scope, s) && scope.device_id === auth.device, 403, 'SCOPE_DENIED');
  check(realmBound(scope, auth.credential), 403, 'SCOPE_DENIED');
  check(outcomeConsistent(outcome), 409, 'OUTCOME_INCONSISTENT');
  const reportSha = await digest(canonicalAuto(outcome, { definition: 'Outcome' }));
  const stored = () => repo.one(s.tenant,
    'SELECT * FROM mcs_auto_outcomes WHERE tenant_id=? AND device_id=? AND report_id=?',
    [auth.device, outcome.report_id]);
  const prior = await stored();
  if (prior) {
    check(prior.report_sha256 === reportSha, 409, 'RESULT_CONFLICT');
    return outcomeAck(outcome, scope, prior, { signing, now });
  }
  const op = await operationFor(repo, s.tenant, auth.device, outcome.operation_id);
  check(op && (op.phase === 'grant_issued' || op.phase === 'started' || op.phase === 'reported' || op.phase === 'unknown'), 409, 'OPERATION_STATE');
  const grant = op.grant_envelope ? envelopePayload(strictJSON(op.grant_envelope, AUTO_LIMITS.depth)) : null;
  check(grant !== null, 409, 'GRANT_MISSING');
  check(outcome.grant_id === grant.grant_id && outcome.attempt_key === grant.attempt_key
    && canonical(outcome.target) === canonical(grant.target)
    && outcome.rollout.rollout_id === (op.rollout_id ?? outcome.rollout.rollout_id)
    && outcome.runtime_generation === grant.runtime_generation, 409, 'BINDING_MISMATCH');
  // report_sequenceはoperation内で単調増加を要求する(UNIQUEだけでは
  // 低いsequenceの後発報告が既採用状態を上書きし得る)。
  const maxSeq = await repo.one(s.tenant,
    'SELECT MAX(report_sequence) AS m FROM mcs_auto_outcomes WHERE tenant_id=? AND device_id=? AND operation_id=?',
    [auth.device, outcome.operation_id]);
  check(outcome.report_sequence > (maxSeq?.m ?? -1), 409, 'REPORT_SEQUENCE_CONFLICT');
  const phase = outcome.state === 'verified' ? 'verified' : outcome.state === 'unknown' ? 'unknown' : 'cancelled';
  const attemptState = outcome.state === 'verified' ? 'consumed' : outcome.state === 'unknown' ? 'unknown' : 'terminal';
  const releaseSlot = outcome.state !== 'unknown';
  const guard = `EXISTS(SELECT 1 FROM mcs_auto_operations WHERE tenant_id=? AND device_id=? AND operation_id=? AND phase IN ('grant_issued','started','reported','unknown'))
    AND NOT EXISTS(SELECT 1 FROM mcs_auto_outcomes WHERE tenant_id=? AND device_id=? AND report_id=?)
    AND NOT EXISTS(SELECT 1 FROM mcs_auto_outcomes WHERE tenant_id=? AND device_id=? AND operation_id=? AND report_sequence>=?)`;
  const guardArgs = [s.tenant, auth.device, outcome.operation_id, s.tenant, auth.device, outcome.report_id,
    s.tenant, auth.device, outcome.operation_id, outcome.report_sequence];
  const writes = [
    [`INSERT INTO mcs_auto_outcomes(tenant_id,device_id,report_id,operation_id,report_sequence,report_raw,report_sha256,grant_id,issued_grant_sha256,received_at,adopted_state)
      SELECT ?,?,?,?,?,?,?,?,?,?,? WHERE $COMMIT`,
      [s.tenant, auth.device, outcome.report_id, outcome.operation_id, outcome.report_sequence,
        canonicalAuto(outcome, { definition: 'Outcome' }), reportSha, outcome.grant_id, op.grant_sha256, now, outcome.state]],
    [`UPDATE mcs_auto_operations SET phase=?,slot_held=?,revision=revision+1,updated_at=$NOW
      WHERE tenant_id=? AND device_id=? AND operation_id=? AND phase IN ('grant_issued','started','reported','unknown') AND $COMMIT`,
      [phase, releaseSlot ? 0 : 1, s.tenant, auth.device, outcome.operation_id]],
    [`UPDATE mcs_auto_attempts SET state=?,terminal_at=CASE WHEN ?='terminal' THEN ? ELSE terminal_at END
      WHERE tenant_id=? AND installation_id=? AND device_id=? AND operation_id=? AND state IN ('reserved','consumed','unknown') AND $COMMIT`,
      [attemptState, attemptState, now, s.tenant, scope.installation, auth.device, outcome.operation_id]],
    ...(releaseSlot ? [slotRelease(s.tenant, scope.environment, outcome.operation_id)] : []),
    ...(outcome.state === 'verified' && op.rollout_id
      ? [[`UPDATE mcs_rollout_assignments SET status='completed' WHERE rollout_id=? AND tenant_id=? AND installation_id=? AND device_id=? AND current_operation_id=? AND status='in_progress' AND $COMMIT`,
        [op.rollout_id, s.tenant, scope.installation, auth.device, outcome.operation_id]]]
      : outcome.state === 'cancelled_no_effect' && op.rollout_id
        // 無影響終了のattemptはassignmentを未開始へ戻し、別operation_idでの再startを可能にする。
        // ('unknown'はROL07のpause対象としてin_progressのまま残し、operator操作で整理する)
        ? [[`UPDATE mcs_rollout_assignments SET status='assigned',current_operation_id=NULL WHERE rollout_id=? AND tenant_id=? AND installation_id=? AND device_id=? AND current_operation_id=? AND status='in_progress' AND $COMMIT`,
          [op.rollout_id, s.tenant, scope.installation, auth.device, outcome.operation_id]]]
        : []),
  ];
  try {
    await repo.commit(s.tenant, autoAttemptId(), now, 'result', guard, guardArgs, writes,
      { auth, audit: { action: 'MCS_AUTO_RESULT', resource: auth.device } });
  } catch (error) {
    const row = await stored();
    if (row) {
      check(row.report_sha256 === reportSha, 409, 'RESULT_CONFLICT');
      return outcomeAck(outcome, scope, row, { signing, now });
    }
    throw error;
  }
  const row = { received_at: now, report_sha256: reportSha };
  return outcomeAck(outcome, scope, row, { signing, now });
}

// SEM27: OutcomeAckはrequest_id=report_id・nonce=Outcome.request_nonce・
// hash=sha256(canonical Outcome bytes)。受領は実行stateを変えない。
async function outcomeAck(outcome, scope, row, { signing, now }) {
  const payload = {
    schema_version: 'mcs.outcome-ack.v3', request_id: outcome.report_id, request_nonce: outcome.request_nonce,
    scope, operation_id: outcome.operation_id, report_id: outcome.report_id,
    outcome_sha256: row.report_sha256, state: 'received',
    received_at: row.received_at, issued_at: row.received_at, expires_at: row.received_at + ACK_TTL_MS,
  };
  validateAutoValue(payload, { definition: 'OutcomeAck' });
  return signAutoPayload(payload, { purpose: 'mcs-auto-ack-v3', ...signing, now });
}

/** POST /v3/mcs/releases/health: HealthObservationを単調headへ記録し署名HealthAckを返す。 */
export async function healthRelease(body, { repo, s, auth, now, signing }) {
  const obs = parseAutoInput(body, { definition: 'HealthObservation' });
  const scope = obs.scope;
  check(scopeMatches(scope, s) && scope.device_id === auth.device, 403, 'SCOPE_DENIED');
  check(realmBound(scope, auth.credential), 403, 'SCOPE_DENIED');
  const op = await operationFor(repo, s.tenant, auth.device, obs.operation_id);
  check(op && (op.phase === 'grant_issued' || op.phase === 'started' || op.phase === 'reported' || op.phase === 'unknown' || op.phase === 'verified'), 409, 'OPERATION_STATE');
  const grant = op.grant_envelope ? envelopePayload(strictJSON(op.grant_envelope, AUTO_LIMITS.depth)) : null;
  // boot_idはgrantへ束縛しない: ROL06の再起動規則上、boot変更は連続区間の
  // リセットとしてhealth_heads側で扱う。generation/target/grant/rolloutは束縛する。
  check(grant !== null && obs.grant_id === grant.grant_id
    && obs.target.release_id === grant.target.release_id
    && obs.runtime_generation === grant.runtime_generation
    && obs.rollout.rollout_id === (op.rollout_id ?? obs.rollout.rollout_id), 409, 'BINDING_MISMATCH');
  const observationSha = await digest(canonicalAuto(obs, { definition: 'HealthObservation' }));
  const head = await repo.one(s.tenant,
    'SELECT * FROM mcs_auto_health_heads WHERE tenant_id=? AND device_id=? AND operation_id=?',
    [auth.device, obs.operation_id]);
  // 単調health_sequence: 同一観測のreplayはack再発行、遅延/別bytesは拒否。
  if (head && obs.health_sequence < head.latest_sequence) throw new HttpError(409, 'HEALTH_STALE');
  if (head && obs.health_sequence === head.latest_sequence) {
    check(head.observation_sha256 === observationSha, 409, 'HEALTH_CONFLICT');
    return healthAck(obs, scope, observationSha, { signing, now, receivedAt: head.received_at });
  }
  // ROL06: 連続健康時間は中央受領のfresh観測区間で計算する。verified outcome受領後の
  // fresh healthyだけが区間を構成し、boot/generation変更・観測鮮度600秒超・受信gap
  // 900秒超・非healthy・未来/後退時刻でリセットする。replayはheadを前進させない。
  const FRESH_MS = 600000, GAP_MS = 900000, FUTURE_TOLERANCE_MS = 30000;
  const verified = op.phase === 'verified';
  const lastObserved = head?.observed_at ?? null;
  const fresh = obs.observed_at <= now + FUTURE_TOLERANCE_MS
    && now - obs.observed_at <= FRESH_MS
    && (lastObserved === null || obs.observed_at >= lastObserved);
  const continuing = !!head && head.status === 'healthy' && head.healthy_since !== null && fresh
    && obs.status === 'healthy' && head.boot_id === obs.boot_id
    && head.runtime_generation === obs.runtime_generation
    && now - head.received_at <= GAP_MS;
  const healthySince = obs.status === 'healthy' && verified && fresh
    ? (continuing ? head.healthy_since : now) : null;
  const guard = `EXISTS(SELECT 1 FROM mcs_auto_operations WHERE tenant_id=? AND device_id=? AND operation_id=? AND phase IN ('grant_issued','started','reported','unknown','verified'))
    AND NOT EXISTS(SELECT 1 FROM mcs_auto_health_heads WHERE tenant_id=? AND device_id=? AND operation_id=? AND latest_sequence>=?)`;
  const guardArgs = [s.tenant, auth.device, obs.operation_id, s.tenant, auth.device, obs.operation_id, obs.health_sequence];
  const writes = [
    [`INSERT INTO mcs_auto_health_heads(tenant_id,device_id,operation_id,latest_sequence,observation_sha256,boot_id,runtime_generation,observed_at,received_at,healthy_since,status,revision)
      SELECT ?,?,?,?,?,?,?,?,?,?,?,1 WHERE $COMMIT
      ON CONFLICT(tenant_id,device_id,operation_id) DO UPDATE SET latest_sequence=excluded.latest_sequence,
        observation_sha256=excluded.observation_sha256,boot_id=excluded.boot_id,runtime_generation=excluded.runtime_generation,
        observed_at=excluded.observed_at,received_at=excluded.received_at,healthy_since=excluded.healthy_since,
        status=excluded.status,revision=mcs_auto_health_heads.revision+1`,
      [s.tenant, auth.device, obs.operation_id, obs.health_sequence, observationSha, obs.boot_id,
        obs.runtime_generation, obs.observed_at, now, healthySince, obs.status]],
  ];
  try {
    await repo.commit(s.tenant, autoAttemptId(), now, 'health', guard, guardArgs, writes,
      { auth, audit: { action: 'MCS_AUTO_HEALTH', resource: auth.device } });
  } catch (error) {
    const cur = await repo.one(s.tenant,
      'SELECT * FROM mcs_auto_health_heads WHERE tenant_id=? AND device_id=? AND operation_id=?',
      [auth.device, obs.operation_id]);
    if (cur && obs.health_sequence === cur.latest_sequence && cur.observation_sha256 === observationSha)
      return healthAck(obs, scope, observationSha, { signing, now, receivedAt: cur.received_at });
    throw error;
  }
  return healthAck(obs, scope, observationSha, { signing, now, receivedAt: now });
}

// HealthAck: request_id=report_id、nonce=observation.request_nonce(SEM27系)。
async function healthAck(obs, scope, observationSha, { signing, now, receivedAt }) {
  const payload = {
    schema_version: 'mcs.health-ack.v3', request_id: obs.report_id, request_nonce: obs.request_nonce,
    scope, report_id: obs.report_id, observation_sha256: observationSha,
    received_at: receivedAt, issued_at: receivedAt, expires_at: receivedAt + ACK_TTL_MS,
  };
  validateAutoValue(payload, { definition: 'HealthAck' });
  return signAutoPayload(payload, { purpose: 'mcs-auto-health-ack-v3', ...signing, now });
}

/** POST /v3/mcs/releases/artifact: release/artifact digest/sizeへ束縛したbytesを返す。 */
export async function artifactRelease(body, { repo, s, auth, now, store }) {
  const request = parseAutoInput(body, { definition: 'ReadArtifactRequest' });
  const scope = request.scope;
  check(scopeMatches(scope, s) && scope.device_id === auth.device, 403, 'SCOPE_DENIED');
  check(realmBound(scope, auth.credential), 403, 'SCOPE_DENIED');
  check(store && typeof store.get === 'function', 503, 'MCS_AUTO_OBJECT_STORE_UNAVAILABLE');
  const enrollment = await repo.one(s.tenant,
    'SELECT * FROM mcs_auto_enrollments WHERE tenant_id=? AND installation_id=? AND device_id=? AND realm_epoch=?',
    [scope.installation, scope.device_id, scope.realm_epoch]);
  check(enrollment && enrollment.state === 'active' && enrollment.product === 'hermes-mcs'
    && enrollment.environment === scope.environment && enrollment.stream_id === scope.stream_id, 404, 'ENROLLMENT_NOT_FOUND');
  const pub = await repo.db.prepare(
    `SELECT * FROM mcs_auto_publications WHERE core_digest=? AND product='hermes-mcs' AND trust_domain=? AND environment=? AND stream_id=? AND phase='registered'`)
    .bind(request.release_id, enrollment.trust_domain, scope.environment, scope.stream_id).first();
  check(pub, 404, 'RELEASE_NOT_FOUND');
  // artifact digest/sizeは登録coreのReleaseRefへ束縛する(端末申告を信用しない)。
  const release = await releaseRef(await assetJson(repo, pub.publication_id, 'release-core.json'), pub);
  check(request.artifact_sha256 === release.artifact_sha256 && request.artifact_size === release.artifact_size,
    409, 'ARTIFACT_MISMATCH');
  const obj = await repo.db.prepare(
    `SELECT * FROM mcs_auto_objects WHERE publication_id=? AND object_sha256=? AND size=? AND status='ready' AND retention_class='release'`)
    .bind(pub.publication_id, request.artifact_sha256, request.artifact_size).first();
  check(obj, 404, 'ARTIFACT_NOT_FOUND');
  const chunks = await repo.db.prepare(
    'SELECT * FROM mcs_auto_chunks WHERE publication_id=? AND object_sha256=? ORDER BY chunk_index')
    .bind(pub.publication_id, request.artifact_sha256).all().then(r => r.results);
  check(chunks.length >= 1, 409, 'ARTIFACT_INVALID');
  // 全chunkを連結すると最大256MiBとなりWorker memoryを超えるため、
  // まず1chunkずつ検証しながら全体hashを確定してから、content-addressed keyから
  // 順に読み直してstream応答する(2回目の読み出しは同一key=同一内容)。
  const hasher = new Sha256();
  let total = 0;
  for (const chunk of chunks) {
    check(chunk.uploaded === 1, 409, 'ARTIFACT_INCOMPLETE');
    const data = await objectBytes(await store.get(chunk.r2_key));
    check(data, 409, 'ARTIFACT_MISSING');
    check(data.length === chunk.size && await digest(data) === chunk.chunk_sha256, 409, 'ARTIFACT_CORRUPT');
    hasher.update(data); total += data.length;
  }
  check(total === request.artifact_size && hasher.finish() === request.artifact_sha256, 409, 'ARTIFACT_CORRUPT');
  let next = 0;
  const stream = new ReadableStream({
    async pull(controller) {
      if (next >= chunks.length) { controller.close(); return; }
      const chunk = chunks[next++];
      const data = await objectBytes(await store.get(chunk.r2_key));
      if (!data) { controller.error(new HttpError(409, 'ARTIFACT_MISSING')); return; }
      check(data.length === chunk.size, 409, 'ARTIFACT_CORRUPT');
      controller.enqueue(data);
    },
  });
  return new Response(stream, { status: 200, headers: {
    'content-type': 'application/octet-stream',
    'content-length': String(total),
    'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
    'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
  } });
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
