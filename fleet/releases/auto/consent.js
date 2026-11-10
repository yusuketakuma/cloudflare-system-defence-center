import { HttpError } from '../../../src/security.js';
import { canonical } from '../../support/contracts.js';
import { uuid } from '../../crypto.js';
import { adminScopeGuard, lookupMembership } from '../../tenancy.js';
import { hashAutoV3, parseAutoInput, canonicalAuto, validateAutoValue } from './contracts.js';
import { signAutoPayload } from './signatures.js';
import { autoAttemptId } from './repository.js';

// CEN08 standing consent: enrollment proposal→署名preview→confirm/revoke。
// receiptsは mcs_auto_enrollment_receipts へ kind別に耐久保存する。
// preview行のrequest_id列はpreview_idを保持しconfirmから直接引く。preview_idは
// request_id/nonce/proposal/scopeからの決定的UUIDで、同一requestの再送は同じ行へ収束する。
const check = (ok, status = 400, code = 'CONTRACT_INVALID') => { if (!ok) throw new HttpError(status, code); };
const PREVIEW_TTL = 300000; // proposal/previewの確認有効期は5分以下

const enrollmentRow = (repo, tenant, scope) => repo.one(tenant,
  'SELECT * FROM mcs_auto_enrollments WHERE tenant_id=? AND installation_id=? AND device_id=? AND realm_epoch=?',
  [scope.installation, scope.device_id, scope.realm_epoch]);

const storedReceipt = (repo, tenant, device, requestId, kind) => repo.one(tenant,
  'SELECT * FROM mcs_auto_enrollment_receipts WHERE tenant_id=? AND device_id=? AND request_id=? AND kind=?',
  [device, requestId, kind]);

const replay = (row, compatible) => { compatible(row); return JSON.parse(row.response_raw); };

export async function derivedUuid(kind, value) {
  const h = (await hashAutoV3(kind, value)).slice(0, 32).split('');
  h[12] = '4'; h[16] = '89ab'[parseInt(h[16], 16) & 3];
  return `${h.slice(0, 8).join('')}-${h.slice(8, 12).join('')}-${h.slice(12, 16).join('')}-${h.slice(16, 20).join('')}-${h.slice(20, 32).join('')}`;
}

function enrollmentProfile(enrollment) {
  if (!enrollment.profile_raw) throw new HttpError(409, 'PROFILE_UNAVAILABLE');
  return validateAutoValue(JSON.parse(enrollment.profile_raw), { definition: 'Profile' });
}

function proposalReceipt(request, proposalSha, enrollmentRevision, acceptedAt, expiresAt) {
  return {
    schema_version: 'mcs.enrollment-proposal-receipt.v3', request_id: request.request_id,
    request_nonce: request.request_nonce, proposal_id: request.proposal_id, proposal_sha256: proposalSha,
    scope: request.scope, enrollment_revision: enrollmentRevision, accepted_at: acceptedAt, expires_at: expiresAt,
  };
}

function scopeMatches(scope, s) {
  return scope.product === 'hermes-mcs' && scope.tenant === s.tenant && scope.installation === s.installation
    && scope.environment === s.environment;
}

// R32/CEN08: scope.realm_epochは本文の自己申告ではなく、device credentialの
// 登録realm正本へ束縛する。非legacyではresolveDeviceScopeが
// credential.realm_epoch==env.REALM_EPOCHを検査済み。legacyでは登録値が正本。
const realmBound = (scope, credential) => !!credential && credential.realm_epoch === scope.realm_epoch;

// credential scopeにはstream_idが無いため、enrollment行の登録値と照合する
function enrollmentMatches(enrollment, scope) {
  return enrollment && enrollment.stream_id === scope.stream_id && enrollment.environment === scope.environment;
}

// R24: policy本文をtyped RolloutPolicyとして検査し、product_scopeがrequest/enrollmentの
// 正規scopeと一致することを確認する。policy_rawはpolicy_sha256で内容に束縛された
// 不変recordのため、読取時の検査でcommitまでの整合が保たれる。
async function rolloutPolicyForScope(policyRow, scope, enrollment) {
  const policy = validateAutoValue(JSON.parse(policyRow.policy_raw), { definition: 'RolloutPolicy' });
  const product = policy.product_scope;
  check(product.environment === scope.environment && product.stream_id === scope.stream_id
    && product.trust_domain === enrollment.trust_domain
    && policy.policy_id === policyRow.policy_id
    && (await hashAutoV3('rollout-policy', policy)) === policyRow.policy_sha256,
    409, 'POLICY_SCOPE_MISMATCH');
  return policy;
}

/** POST /admin/v3/mcs/enrollments/propose: tenant_admin/operatorがpolicy案を固定する。端末同意は触れない。 */
export async function proposeEnrollment(body, { repo, s, admin, now, env }) {
  const request = parseAutoInput(body, { definition: 'EnrollmentProposalRequest' });
  check(scopeMatches(request.scope, s), 403, 'SCOPE_DENIED');
  const scope = request.scope;
  // R27: device限定のfleet.manage grantを対象deviceへ再検査する。入口で早期拒否し、
  // commit guard側でも同じadminScopeGuardを再評価する(race安全)。
  await lookupMembership(repo.db, s, admin, env, { permission: 'fleet.manage', device: scope.device_id });
  const deviceGuard = adminScopeGuard(env, s, admin, { permission: 'fleet.manage', device: scope.device_id });
  // R32: 本文realm_epochを対象deviceの登録credential realmへ束縛する。
  // body/enrollment行のrealm_epochは自己申告なので現行realmの判定に使わない。
  const cred = await repo.one(s.tenant,
    `SELECT realm_epoch FROM device_credentials WHERE tenant_id=? AND device_id=?
     ORDER BY CASE WHEN status='active' THEN 0 ELSE 1 END, generation DESC LIMIT 1`,
    [scope.device_id]);
  check(cred && cred.realm_epoch === scope.realm_epoch, 403, 'SCOPE_DENIED');
  const proposalSha = await hashAutoV3('enrollment-proposal', request);
  const prior = await repo.one(s.tenant, 'SELECT * FROM mcs_auto_enrollment_proposals WHERE tenant_id=? AND proposal_id=?',
    [request.proposal_id]);
  if (prior) {
    check(prior.proposal_sha256 === proposalSha && prior.request_id === request.request_id, 409, 'PROPOSAL_CONFLICT');
    return proposalReceipt(request, prior.proposal_sha256, prior.expected_enrollment_revision + 1, prior.created_at, prior.expires_at);
  }
  const enrollment = await enrollmentRow(repo, s.tenant, scope);
  check(enrollment && enrollmentMatches(enrollment, scope), 404, 'ENROLLMENT_NOT_FOUND');
  // mcs_auto_policy_versionsはtenant非依存のglobal tableのためrepo.oneのtenant自動bindを使わない
  const policy = await repo.db.prepare('SELECT * FROM mcs_auto_policy_versions WHERE policy_id=? AND policy_sha256=? AND active=1')
    .bind(request.rollout_policy_id, request.rollout_policy_sha256).first();
  check(policy, 404, 'POLICY_NOT_FOUND');
  const policyDoc = await rolloutPolicyForScope(policy, scope, enrollment);
  check(policy.valid_from <= now
    && (policy.valid_until === null || policy.valid_until > now)
    && request.consent_expires_at <= policyDoc.expires_at, 409, 'POLICY_MISMATCH');
  const profile = enrollmentProfile(enrollment);
  check(profile.profile_sha256 === request.profile_sha256
    && enrollment.profile_sha256 === request.profile_sha256, 409, 'PROFILE_MISMATCH');
  check(request.expected_enrollment_revision === enrollment.enrollment_revision, 409, 'REVISION_CONFLICT');
  const expiresAt = Math.min(now + PREVIEW_TTL, request.consent_expires_at);
  check(expiresAt > now, 409, 'POLICY_EXPIRED');
  const actorRef = await hashAutoV3('actor', { issuer: admin.issuer, subject: admin.subject });
  const receipt = proposalReceipt(request, proposalSha, enrollment.enrollment_revision + 1, now, expiresAt);
  const guard = `EXISTS(SELECT 1 FROM mcs_auto_enrollments WHERE tenant_id=? AND installation_id=? AND device_id=? AND realm_epoch=? AND enrollment_revision=?)
    AND EXISTS(SELECT 1 FROM mcs_auto_policy_versions WHERE policy_id=? AND policy_sha256=? AND active=1)
    AND NOT EXISTS(SELECT 1 FROM mcs_auto_enrollment_proposals WHERE tenant_id=? AND proposal_id=?)`;
  const guardArgs = [s.tenant, scope.installation, scope.device_id, scope.realm_epoch, enrollment.enrollment_revision,
    request.rollout_policy_id, request.rollout_policy_sha256, s.tenant, request.proposal_id];
  const writes = [
    [`INSERT INTO mcs_auto_enrollment_proposals(tenant_id,proposal_id,request_id,proposal_raw,proposal_sha256,actor_ref,scope,profile_sha256,rollout_policy_sha256,expected_enrollment_revision,expires_at,created_at)
      SELECT ?,?,?,?,?,?,?,?,?,?,?,? WHERE $COMMIT`,
      [s.tenant, request.proposal_id, request.request_id, canonicalAuto(request, { definition: 'EnrollmentProposalRequest' }), proposalSha,
        actorRef, canonical(scope), request.profile_sha256, request.rollout_policy_sha256,
        request.expected_enrollment_revision, expiresAt, now]],
    [`UPDATE mcs_auto_enrollments SET enrollment_revision=enrollment_revision+1,updated_at=$NOW
      WHERE tenant_id=? AND installation_id=? AND device_id=? AND realm_epoch=? AND enrollment_revision=? AND $COMMIT`,
      [s.tenant, scope.installation, scope.device_id, scope.realm_epoch, enrollment.enrollment_revision]],
  ];
  await repo.commit(s.tenant, autoAttemptId(), now, 'enrollment_proposal', guard, guardArgs, writes,
    { admin: { issuer: admin.issuer, subject: admin.subject, expiresAt: admin.expiresAt, csrfExpiresAt: admin.csrfExpiresAt,
      guard: deviceGuard },
      audit: { action: 'MCS_AUTO_ENROLLMENT_PROPOSED', resource: `${scope.tenant}/${scope.device_id}` } });
  return receipt;
}

/** POST /v3/mcs/releases/consent-preview: 端末がproposalを指定して署名previewを受け取る。 */
export async function issueConsentPreview(body, { repo, s, auth, now, signing }) {
  const request = parseAutoInput(body, { definition: 'ConsentPreviewRequest' });
  const scope = request.scope;
  check(scopeMatches(scope, s) && scope.device_id === auth.device
    && realmBound(scope, auth.credential), 403, 'SCOPE_DENIED');
  const previewId = await derivedUuid('consent-preview-id', {
    request_id: request.request_id, request_nonce: request.request_nonce,
    central_proposal_id: request.central_proposal_id, scope: canonical(scope),
  });
  const prior = await storedReceipt(repo, s.tenant, auth.device, previewId, 'preview');
  if (prior) return replay(prior, row => check(row.scope === canonical(scope), 409, 'PREVIEW_CONFLICT'));
  const proposal = await repo.one(s.tenant, 'SELECT * FROM mcs_auto_enrollment_proposals WHERE tenant_id=? AND proposal_id=?',
    [request.central_proposal_id]);
  check(proposal && proposal.expires_at > now, 404, 'PROPOSAL_NOT_FOUND');
  const proposalRaw = JSON.parse(proposal.proposal_raw);
  check(proposal.scope === canonical(scope) && proposal.profile_sha256 === request.profile_sha256, 409, 'PROPOSAL_MISMATCH');
  const enrollment = await enrollmentRow(repo, s.tenant, scope);
  check(enrollmentMatches(enrollment, scope) && enrollment.state === 'pending' && enrollment.consent_id === null
    && enrollment.profile_sha256 === request.profile_sha256, 409, 'ENROLLMENT_STATE');
  const profile = enrollmentProfile(enrollment);
  const preview = {
    schema_version: 'mcs.consent-preview.v3', request_id: request.request_id, request_nonce: request.request_nonce,
    preview_id: previewId, central_proposal_id: request.central_proposal_id,
    scope, profile,
    central_policy_id: request.central_proposal_id, central_policy_sha256: proposal.proposal_sha256,
    policy_epoch: enrollment.central_policy_epoch, local_consent_epoch: enrollment.local_consent_epoch,
    timezone: proposalRaw.timezone, windows: proposalRaw.windows,
    max_prepare_seconds: proposalRaw.max_prepare_seconds,
    max_prepare_attempts_24h: proposalRaw.max_prepare_attempts_24h,
    max_prepare_seconds_24h: proposalRaw.max_prepare_seconds_24h,
    early_adopter: proposalRaw.early_adopter, allowed_class: 'code-only-compatible',
    consent_expires_at: proposalRaw.consent_expires_at,
    issued_at: now, expires_at: Math.min(now + PREVIEW_TTL, proposalRaw.consent_expires_at, proposal.expires_at),
    rollout_policy_sha256: proposal.rollout_policy_sha256,
  };
  check(preview.expires_at > now, 409, 'PREVIEW_EXPIRED');
  validateAutoValue(preview, { definition: 'ConsentPreview' });
  const previewSha = await hashAutoV3('consent-preview', preview);
  const envelope = await signAutoPayload(preview, { purpose: 'mcs-auto-consent-preview-v3', ...signing, now });
  await repo.commit(s.tenant, autoAttemptId(), now, 'consent_preview',
    `EXISTS(SELECT 1 FROM mcs_auto_enrollment_proposals WHERE tenant_id=? AND proposal_id=? AND expires_at>$NOW)
     AND EXISTS(SELECT 1 FROM mcs_auto_enrollments WHERE tenant_id=? AND installation_id=? AND device_id=? AND realm_epoch=? AND state='pending' AND consent_id IS NULL)
     AND NOT EXISTS(SELECT 1 FROM mcs_auto_enrollment_receipts WHERE tenant_id=? AND device_id=? AND request_id=? AND kind='preview')`,
    [s.tenant, request.central_proposal_id, s.tenant, scope.installation, scope.device_id, scope.realm_epoch,
      s.tenant, auth.device, previewId],
    [[`INSERT INTO mcs_auto_enrollment_receipts(tenant_id,device_id,request_id,kind,body_sha256,scope,consent_receipt_sha256,response_raw,created_at)
       SELECT ?,?,?,?,?,?,?,?,? WHERE $COMMIT`,
      [s.tenant, auth.device, previewId, 'preview', previewSha, canonical(scope), null, canonical(envelope), now]]],
    { auth, audit: { action: 'MCS_AUTO_CONSENT_PREVIEW', resource: auth.device } });
  return envelope;
}

function decodePreview(envelope) {
  const b64 = envelope.payload.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - envelope.payload.length % 4) % 4);
  return validateAutoValue(JSON.parse(Buffer.from(b64, 'base64').toString('utf8')), { definition: 'ConsentPreview' });
}

/** POST /v3/mcs/releases/consent-confirm: 人が確認したStandingConsentをenrollmentへCASする。 */
export async function confirmConsent(body, { repo, s, auth, now, signing }) {
  const request = parseAutoInput(body, { definition: 'ConsentConfirmRequest' });
  const requestSha = await hashAutoV3('consent-confirm-request', request);
  const prior = await storedReceipt(repo, s.tenant, auth.device, request.request_id, 'confirm');
  if (prior) return replay(prior, row => check(row.body_sha256 === requestSha, 409, 'CONFIRM_CONFLICT'));
  const previewRow = await storedReceipt(repo, s.tenant, auth.device, request.preview_id, 'preview');
  check(previewRow, 404, 'PREVIEW_NOT_FOUND');
  const preview = decodePreview(JSON.parse(previewRow.response_raw));
  check(preview.preview_id === request.preview_id && preview.expires_at > now, 409, 'PREVIEW_EXPIRED');
  const previewSha = await hashAutoV3('consent-preview', preview);
  check(previewSha === request.preview_sha256 && previewSha === previewRow.body_sha256, 409, 'PREVIEW_MISMATCH');
  const consent = validateAutoValue(request.consent, { definition: 'StandingConsent' });
  check(scopeMatches(consent.scope, s) && consent.scope.device_id === auth.device
    && realmBound(consent.scope, auth.credential), 403, 'SCOPE_DENIED');
  // SEM10: consentはpreview・proposal・現在epoch・実確認receipt・有効期限と一致する。
  check(canonical(consent.scope) === canonical(preview.scope)
    && canonical(consent.profile) === canonical(preview.profile)
    && consent.allowed_class === preview.allowed_class
    && consent.timezone === preview.timezone
    && canonical(consent.windows) === canonical(preview.windows)
    && consent.max_prepare_seconds === preview.max_prepare_seconds
    && consent.max_prepare_count_24h === preview.max_prepare_attempts_24h
    && consent.max_prepare_seconds_24h === preview.max_prepare_seconds_24h
    && consent.early_adopter === preview.early_adopter
    && consent.central_policy_id === preview.central_policy_id
    && consent.central_policy_sha256 === preview.central_policy_sha256
    && consent.policy_epoch === preview.policy_epoch
    && consent.local_consent_epoch === preview.local_consent_epoch
    && consent.rollout_policy_sha256 === preview.rollout_policy_sha256
    && consent.expires_at <= preview.consent_expires_at
    && consent.confirmed_at <= now && consent.expires_at > now
    && consent.enabled === true
    && uuid(consent.confirmation_receipt_id), 409, 'CONSENT_MISMATCH');
  const consentSha = await hashAutoV3('standing-consent', consent);
  const enrollment = await enrollmentRow(repo, s.tenant, consent.scope);
  check(enrollmentMatches(enrollment, consent.scope) && enrollment.state === 'pending' && enrollment.consent_id === null
    && enrollment.local_consent_epoch === consent.local_consent_epoch
    && enrollment.central_policy_epoch === consent.policy_epoch
    && enrollment.profile_sha256 === consent.profile.profile_sha256, 409, 'ENROLLMENT_STATE');
  // R1: preview発行後の再提案・policy失効をconfirm時点で再検査する。
  const proposal = await repo.one(s.tenant, 'SELECT * FROM mcs_auto_enrollment_proposals WHERE tenant_id=? AND proposal_id=?',
    [preview.central_proposal_id]);
  check(proposal && proposal.expires_at > now && proposal.scope === canonical(consent.scope)
    && proposal.profile_sha256 === consent.profile.profile_sha256
    && proposal.rollout_policy_sha256 === preview.rollout_policy_sha256
    && proposal.proposal_sha256 === preview.central_policy_sha256
    && proposal.expected_enrollment_revision + 1 === enrollment.enrollment_revision, 409, 'PROPOSAL_STALE');
  const policy = await repo.db.prepare(
    'SELECT * FROM mcs_auto_policy_versions WHERE policy_sha256=? AND active=1 AND valid_from<=? AND (valid_until IS NULL OR valid_until>?)')
    .bind(preview.rollout_policy_sha256, now, now).first();
  check(policy, 409, 'POLICY_STALE');
  // R24: confirm時点でもpolicy本文のproduct_scopeをconsent scopeへ再照合する。
  await rolloutPolicyForScope(policy, consent.scope, enrollment);
  const receipt = {
    schema_version: 'mcs.consent-receipt.v3', request_id: request.request_id, request_nonce: request.request_nonce,
    scope: consent.scope, consent_id: consent.consent_id, consent_sha256: consentSha,
    local_consent_epoch: consent.local_consent_epoch, policy_epoch: consent.policy_epoch,
    // R3: receiptのexpires_atはACK期限(<=300秒)で、同意本体の期限とは分離する。
    status: 'active', accepted_at: now, issued_at: now, expires_at: Math.min(now + 300000, consent.expires_at),
  };
  validateAutoValue(receipt, { definition: 'ConsentReceipt' });
  const envelope = await signAutoPayload(receipt, { purpose: 'mcs-auto-consent-receipt-v3', ...signing, now });
  const guard = `EXISTS(SELECT 1 FROM mcs_auto_enrollment_receipts WHERE tenant_id=? AND device_id=? AND request_id=? AND kind='preview' AND body_sha256=?)
    AND EXISTS(SELECT 1 FROM mcs_auto_enrollments WHERE tenant_id=? AND installation_id=? AND device_id=? AND realm_epoch=? AND state='pending' AND consent_id IS NULL
      AND local_consent_epoch=? AND central_policy_epoch=? AND profile_sha256=? AND enrollment_revision=?)
    AND EXISTS(SELECT 1 FROM mcs_auto_enrollment_proposals WHERE tenant_id=? AND proposal_id=? AND expires_at>$NOW AND expected_enrollment_revision=? AND rollout_policy_sha256=?)
    AND EXISTS(SELECT 1 FROM mcs_auto_policy_versions WHERE policy_sha256=? AND active=1 AND valid_from<=$NOW AND (valid_until IS NULL OR valid_until>$NOW))
    AND NOT EXISTS(SELECT 1 FROM mcs_auto_enrollment_receipts WHERE tenant_id=? AND device_id=? AND request_id=? AND kind='confirm')`;
  const guardArgs = [s.tenant, auth.device, request.preview_id, previewSha,
    s.tenant, consent.scope.installation, consent.scope.device_id, consent.scope.realm_epoch,
    enrollment.local_consent_epoch, enrollment.central_policy_epoch, enrollment.profile_sha256, enrollment.enrollment_revision,
    s.tenant, preview.central_proposal_id, proposal.expected_enrollment_revision, proposal.rollout_policy_sha256,
    preview.rollout_policy_sha256,
    s.tenant, auth.device, request.request_id];
  const writes = [
    [`UPDATE mcs_auto_enrollments SET state='active',consent_id=?,consent_sha256=?,consent_raw=?,local_consent_epoch=?,central_policy_epoch=?,profile_sha256=?,expires_at=?,updated_at=$NOW
      WHERE tenant_id=? AND installation_id=? AND device_id=? AND realm_epoch=? AND state='pending' AND consent_id IS NULL
      AND local_consent_epoch=? AND central_policy_epoch=? AND profile_sha256=? AND enrollment_revision=? AND $COMMIT`,
      [consent.consent_id, consentSha, canonicalAuto(consent, { definition: 'StandingConsent' }), consent.local_consent_epoch,
        consent.policy_epoch, consent.profile.profile_sha256, consent.expires_at,
        s.tenant, consent.scope.installation, consent.scope.device_id, consent.scope.realm_epoch,
        enrollment.local_consent_epoch, enrollment.central_policy_epoch, enrollment.profile_sha256, enrollment.enrollment_revision]],
    [`INSERT INTO mcs_auto_enrollment_receipts(tenant_id,device_id,request_id,kind,body_sha256,scope,consent_receipt_sha256,response_raw,created_at)
      SELECT ?,?,?,?,?,?,?,?,? WHERE $COMMIT`,
      [s.tenant, auth.device, request.request_id, 'confirm', requestSha, canonical(consent.scope), consentSha, canonical(envelope), now]],
  ];
  try {
    await repo.commit(s.tenant, autoAttemptId(), now, 'consent_confirm', guard, guardArgs, writes,
      { auth, audit: { action: 'MCS_AUTO_CONSENT_CONFIRMED', resource: auth.device } });
  } catch (error) {
    const row = await storedReceipt(repo, s.tenant, auth.device, request.request_id, 'confirm');
    if (row) return replay(row, r => check(r.body_sha256 === requestSha, 409, 'CONFIRM_CONFLICT'));
    throw error;
  }
  return envelope;
}

/** POST /v3/mcs/releases/consent-revoke: 端末のlocal撤回(epoch前進)を中央へ反映し今後のgrantを拒否する。 */
export async function revokeConsent(body, { repo, s, auth, now, signing }) {
  const request = parseAutoInput(body, { definition: 'ConsentRevokeRequest' });
  const scope = request.scope;
  check(scopeMatches(scope, s) && scope.device_id === auth.device
    && realmBound(scope, auth.credential), 403, 'SCOPE_DENIED');
  const requestSha = await hashAutoV3('consent-revoke-request', request);
  const prior = await storedReceipt(repo, s.tenant, auth.device, request.request_id, 'revoke');
  if (prior) return replay(prior, row => check(row.body_sha256 === requestSha, 409, 'REVOKE_CONFLICT'));
  const enrollment = await enrollmentRow(repo, s.tenant, scope);
  check(enrollmentMatches(enrollment, scope) && enrollment.state === 'active' && enrollment.consent_id === request.consent_id
    && enrollment.local_consent_epoch === request.previous_local_consent_epoch
    && request.new_local_consent_epoch === request.previous_local_consent_epoch + 1
    && request.observed_at <= now, 409, 'ENROLLMENT_STATE');
  // R3: receipt期限はACK用の300秒上限。同意/enrollment本体の期限とは分離する。
  const expiresAt = Math.min(now + 300000, enrollment.expires_at ?? now + PREVIEW_TTL);
  const receipt = {
    schema_version: 'mcs.consent-receipt.v3', request_id: request.request_id, request_nonce: request.request_nonce,
    scope, consent_id: request.consent_id, consent_sha256: enrollment.consent_sha256,
    local_consent_epoch: request.new_local_consent_epoch, policy_epoch: enrollment.central_policy_epoch,
    status: 'revoked', accepted_at: now, issued_at: now, expires_at: expiresAt,
  };
  check(receipt.expires_at > now, 409, 'RECEIPT_EXPIRED');
  validateAutoValue(receipt, { definition: 'ConsentReceipt' });
  const envelope = await signAutoPayload(receipt, { purpose: 'mcs-auto-consent-receipt-v3', ...signing, now });
  // R6: UPDATEのCAS条件(central_policy_epoch/enrollment_revision)をguardへも揃え、
  // read→署名→commit間の世代進行でUPDATE 0行のままreceiptだけ残るのを防ぐ。
  const guard = `EXISTS(SELECT 1 FROM mcs_auto_enrollments WHERE tenant_id=? AND installation_id=? AND device_id=? AND realm_epoch=? AND state='active' AND consent_id=? AND local_consent_epoch=? AND central_policy_epoch=? AND enrollment_revision=?)
    AND NOT EXISTS(SELECT 1 FROM mcs_auto_enrollment_receipts WHERE tenant_id=? AND device_id=? AND request_id=? AND kind='revoke')`;
  const guardArgs = [s.tenant, scope.installation, scope.device_id, scope.realm_epoch, request.consent_id, request.previous_local_consent_epoch,
    enrollment.central_policy_epoch, enrollment.enrollment_revision,
    s.tenant, auth.device, request.request_id];
  const writes = [
    [`UPDATE mcs_auto_enrollments SET state='revoked',local_consent_epoch=?,updated_at=$NOW
      WHERE tenant_id=? AND installation_id=? AND device_id=? AND realm_epoch=? AND state='active' AND consent_id=? AND local_consent_epoch=?
      AND central_policy_epoch=? AND enrollment_revision=? AND $COMMIT`,
      [request.new_local_consent_epoch, s.tenant, scope.installation, scope.device_id, scope.realm_epoch, request.consent_id, request.previous_local_consent_epoch,
        enrollment.central_policy_epoch, enrollment.enrollment_revision]],
    [`INSERT INTO mcs_auto_enrollment_receipts(tenant_id,device_id,request_id,kind,body_sha256,scope,consent_receipt_sha256,response_raw,created_at)
      SELECT ?,?,?,?,?,?,?,?,? WHERE $COMMIT`,
      [s.tenant, auth.device, request.request_id, 'revoke', requestSha, canonical(scope), enrollment.consent_sha256, canonical(envelope), now]],
  ];
  try {
    await repo.commit(s.tenant, autoAttemptId(), now, 'consent_revoke', guard, guardArgs, writes,
      { auth, audit: { action: 'MCS_AUTO_CONSENT_REVOKED', resource: auth.device } });
  } catch (error) {
    const row = await storedReceipt(repo, s.tenant, auth.device, request.request_id, 'revoke');
    if (row) return replay(row, r => check(r.body_sha256 === requestSha, 409, 'REVOKE_CONFLICT'));
    throw error;
  }
  return envelope;
}
