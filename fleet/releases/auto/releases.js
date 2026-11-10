import { HttpError, strictJSON } from '../../../src/security.js';
import { canonical } from '../../support/contracts.js';
import { hashReleaseCore, hashReleaseManifest } from '../contracts.js';
import { AUTO_LIMITS, hashAutoV3, parseAutoInput, canonicalAuto, validateAutoValue } from './contracts.js';
import { signAutoPayload, verifyAutoEnvelope } from './signatures.js';
import { autoAttemptId } from './repository.js';
import { activePolicy } from './rollout.js';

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
