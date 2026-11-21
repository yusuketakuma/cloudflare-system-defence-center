import { HttpError, digest } from '../../../src/security.js';
import { canonical } from '../../support/contracts.js';
import { hashAutoV3, parseAutoInput, canonicalAuto, validateAutoValue } from './contracts.js';
import { derivedUuid } from './consent.js';
import { autoAttemptId } from './repository.js';

// CEN admin: RolloutPolicyのpreview→approve/revoke。policy_versionsはglobal正本、
// previews/actionsはtenant帰属のdurable記録。revokeはactiveを落とすだけでbytesを改変しない。
const check = (ok, status = 400, code = 'CONTRACT_INVALID') => { if (!ok) throw new HttpError(status, code); };
const PREVIEW_TTL = 300000;
const MEMBERSHIP = `EXISTS(SELECT 1 FROM admin_memberships WHERE tenant_id=? AND issuer=? AND subject=? AND active=1 AND role IN ('tenant_admin','operator_owner'))`;
// CEN02/07: global policy表はself operator_owner + release.rollout.manage grantの両方を要求する。
// tenant_adminは自tenantの同意系のみで、global policyを変更できない。
// R7: commit guardは$NOWでcommit時点のgrant期限を再評価する。読取り事前検査だけが
// 要求開始時のnowを通常bindで使い、2つのSQLを分離する。
// 運用前提: 'self'のtenant_contracts行とpolicy_epoch/realm_epochの整合が必須。
// 未整備環境では本guardが全管理APIをfail-closedで拒否する(意図)。デプロイ検証で確認すること。
const POLICY_GUARD = `EXISTS(SELECT 1 FROM admin_memberships m WHERE m.tenant_id='self' AND m.issuer=? AND m.subject=? AND m.active=1 AND m.role='operator_owner')
  AND EXISTS(SELECT 1 FROM admin_scope_grants g JOIN tenant_contracts c ON c.tenant_id=g.tenant_id
    WHERE g.tenant_id='self' AND g.issuer=? AND g.subject=? AND g.permission='release.rollout.manage'
    AND g.revoked_at IS NULL AND g.not_before<=$NOW AND g.expires_at>$NOW AND g.policy_epoch=c.policy_epoch AND g.realm_epoch=?)`;
const POLICY_GUARD_READ = POLICY_GUARD.replaceAll('$NOW', '?');

const policyHead = (repo, policyId) => repo.db.prepare(
  'SELECT * FROM mcs_auto_policy_versions WHERE policy_id=? ORDER BY policy_revision DESC LIMIT 1').bind(policyId).first();
const storedPreview = (repo, previewId) => repo.db.prepare('SELECT * FROM mcs_auto_policy_previews WHERE preview_id=?').bind(previewId).first();
const storedAction = (repo, tenant, requestId) => repo.one(tenant,
  'SELECT * FROM mcs_auto_policy_actions WHERE tenant_id=? AND request_id=?', [requestId]);
const actorRef = admin => hashAutoV3('actor', { issuer: admin.issuer, subject: admin.subject });
const previewSha = preview => digest(canonicalAuto(preview, { definition: 'PolicyPreview' }));
const adminGuard = (s, admin) => ({ sql: MEMBERSHIP, args: [s.tenant, admin.issuer, admin.subject] });
const adminAuth = (s, admin) => ({ issuer: admin.issuer, subject: admin.subject, expiresAt: admin.expiresAt,
  csrfExpiresAt: admin.csrfExpiresAt, guard: adminGuard(s, admin) });
const policyAuth = (s, admin, env, now) => ({ issuer: admin.issuer, subject: admin.subject, expiresAt: admin.expiresAt,
  csrfExpiresAt: admin.csrfExpiresAt,
  guard: { sql: POLICY_GUARD, args: [admin.issuer, admin.subject, admin.issuer, admin.subject, env?.REALM_EPOCH ?? null] } });
// commit guardはrace安全な最終防衛。入口では同じ条件を読取り専用で先に検査し403で早期拒否する。
const policyPermitted = (repo, admin, env, now) => repo.db.prepare(`SELECT 1 AS ok WHERE ${POLICY_GUARD_READ}`)
  .bind(admin.issuer, admin.subject, admin.issuer, admin.subject, now, now, env?.REALM_EPOCH ?? null).first();
// rollout.jsも同じglobal policy権限(self operator_owner+release.rollout.manage grant)を使う。
export { policyPermitted, policyAuth };

function policyReceipt(request, policyId, policySha, revision, status, acceptedAt) {
  return { schema_version: 'mcs.policy-receipt.v3', request_id: request.request_id, request_nonce: request.request_nonce,
    policy_id: policyId, policy_sha256: policySha, policy_revision: revision, status, accepted_at: acceptedAt };
}

/** POST /admin/v3/mcs/policies/preview: operatorがpolicy案とactionを固定する。 */
export async function previewPolicy(body, { repo, s, admin, now, env }) {
  const request = parseAutoInput(body, { definition: 'PolicyPreviewRequest' });
  check(s.tenant === 'self', 403, 'SCOPE_DENIED');
  check(await policyPermitted(repo, admin, env, now), 403, 'SCOPE_DENIED');
  const policy = validateAutoValue(request.policy, { definition: 'RolloutPolicy' });
  const policySha = await hashAutoV3('rollout-policy', policy);
  const policyRaw = canonicalAuto(policy, { definition: 'RolloutPolicy' });
  const head = await policyHead(repo, policy.policy_id);
  const current = head?.policy_revision ?? 0;
  check(request.expected_policy_revision === current, 409, 'REVISION_CONFLICT');
  if (request.action === 'approve') {
    check(policy.policy_revision === current + 1, 409, 'POLICY_REVISION');
    check(policy.issued_at <= now && policy.expires_at > now, 409, 'POLICY_EXPIRED');
    check(!(head && head.policy_sha256 === policySha), 409, 'POLICY_DUPLICATE');
  } else {
    check(head && head.active === 1 && head.policy_revision === policy.policy_revision
      && head.policy_sha256 === policySha, 409, 'POLICY_MISMATCH');
  }
  const ref = await actorRef(admin);
  const previewId = await derivedUuid('policy-preview', {
    request_id: request.request_id, request_nonce: request.request_nonce, action: request.action,
    policy_sha256: policySha, expected_policy_revision: current,
  });
  const prior = await storedPreview(repo, previewId);
  if (prior) {
    const stored = JSON.parse(prior.preview_raw);
    check(stored.action === request.action && stored.policy_sha256 === policySha
      && stored.expected_policy_revision === current, 409, 'PREVIEW_CONFLICT');
    return stored;
  }
  const preview = {
    schema_version: 'mcs.policy-preview.v3', request_id: request.request_id, request_nonce: request.request_nonce,
    preview_id: previewId, action: request.action, policy, policy_sha256: policySha,
    expected_policy_revision: current, actor_ref: ref, issued_at: now, expires_at: now + PREVIEW_TTL,
  };
  validateAutoValue(preview, { definition: 'PolicyPreview' });
  const existence = current === 0
    ? 'NOT EXISTS(SELECT 1 FROM mcs_auto_policy_versions WHERE policy_id=?)'
    : request.action === 'approve'
      ? 'EXISTS(SELECT 1 FROM mcs_auto_policy_versions WHERE policy_id=? AND policy_revision=? AND active=1)'
      : 'EXISTS(SELECT 1 FROM mcs_auto_policy_versions WHERE policy_id=? AND policy_revision=? AND policy_sha256=? AND active=1)';
  const guard = `(${existence}) AND NOT EXISTS(SELECT 1 FROM mcs_auto_policy_previews WHERE preview_id=?)`;
  const guardArgs = current === 0 ? [policy.policy_id, previewId]
    : request.action === 'approve' ? [policy.policy_id, current, previewId]
    : [policy.policy_id, current, policySha, previewId];
  await repo.commit(s.tenant, autoAttemptId(), now, 'policy_preview', guard, guardArgs,
    [[`INSERT INTO mcs_auto_policy_previews(preview_id,action,policy_id,policy_sha256,policy_revision,policy_raw,actor_ref,expected_policy_revision,preview_raw,expires_at,created_at)
       SELECT ?,?,?,?,?,?,?,?,?,?,? WHERE $COMMIT`,
      [previewId, request.action, policy.policy_id, policySha, policy.policy_revision, policyRaw, ref, current,
        canonicalAuto(preview, { definition: 'PolicyPreview' }), preview.expires_at, now]]],
    { admin: policyAuth(s, admin, env, now), audit: { action: 'MCS_AUTO_POLICY_PREVIEW', resource: policy.policy_id } });
  return preview;
}

/** POST /admin/v3/mcs/policies/approve|revoke: previewに束縛された確定操作。 */
export async function actionPolicy(body, { repo, s, admin, now, env }) {
  const request = parseAutoInput(body, { definition: 'PolicyActionRequest' });
  check(s.tenant === 'self', 403, 'SCOPE_DENIED');
  check(await policyPermitted(repo, admin, env, now), 403, 'SCOPE_DENIED');
  const requestSha = await hashAutoV3('policy-action-request', request);
  const prior = await storedAction(repo, s.tenant, request.request_id);
  if (prior) {
    check(prior.body_sha256 === requestSha, 409, 'ACTION_CONFLICT');
    return JSON.parse(prior.receipt_raw);
  }
  const row = await storedPreview(repo, request.preview_id);
  check(row && row.expires_at > now, 404, 'PREVIEW_NOT_FOUND');
  const preview = validateAutoValue(JSON.parse(row.preview_raw), { definition: 'PolicyPreview' });
  check(preview.preview_id === request.preview_id && preview.action === request.action
    && preview.policy.policy_id === request.policy_id && preview.policy_sha256 === request.policy_sha256
    && preview.expected_policy_revision === request.expected_policy_revision
    && preview.actor_ref === await actorRef(admin)
    && await previewSha(preview) === request.preview_sha256
    && (request.action === 'approve' ? request.reason_code === 'POLICY_APPROVED' : request.reason_code === 'POLICY_REVOKED'),
    409, 'PREVIEW_MISMATCH');
  const policy = preview.policy, policySha = preview.policy_sha256;
  const head = await policyHead(repo, policy.policy_id);
  const current = head?.policy_revision ?? 0;
  check(current === preview.expected_policy_revision, 409, 'REVISION_CONFLICT');
  const receipt = policyReceipt(request, policy.policy_id, policySha,
    request.action === 'approve' ? policy.policy_revision : current,
    request.action === 'approve' ? 'active' : 'revoked', now);
  validateAutoValue(receipt, { definition: 'PolicyReceipt' });
  const receiptSha = await hashAutoV3('policy-receipt', receipt);
  const writes = [];
  if (request.action === 'approve') {
    check(policy.policy_revision === current + 1 && policy.issued_at <= now && policy.expires_at > now, 409, 'POLICY_EXPIRED');
    writes.push(
      [`UPDATE mcs_auto_policy_versions SET active=0 WHERE policy_id=? AND $COMMIT`, [policy.policy_id]],
      [`INSERT INTO mcs_auto_policy_versions(policy_id,policy_revision,policy_raw,policy_sha256,approved_actor_ref,approval_receipt_sha256,valid_from,valid_until,active)
         SELECT ?,?,?,?,?,?,?,?,1 WHERE $COMMIT`,
        [policy.policy_id, policy.policy_revision, row.policy_raw, policySha, preview.actor_ref, receiptSha, now, policy.expires_at]],
    );
  } else {
    check(head && head.active === 1 && head.policy_sha256 === policySha, 409, 'POLICY_MISMATCH');
    writes.push([`UPDATE mcs_auto_policy_versions SET active=0 WHERE policy_id=? AND policy_revision=? AND active=1 AND $COMMIT`,
      [policy.policy_id, current]]);
  }
  writes.push([`INSERT INTO mcs_auto_policy_actions(tenant_id,request_id,action,policy_id,policy_sha256,preview_id,body_sha256,receipt_raw,created_at)
     SELECT ?,?,?,?,?,?,?,?,? WHERE $COMMIT`,
    [s.tenant, request.request_id, request.action, policy.policy_id, policySha, request.preview_id, requestSha,
      canonical(receipt), now]]);
  const guard = `EXISTS(SELECT 1 FROM mcs_auto_policy_previews WHERE preview_id=? AND expires_at>$NOW)
    AND (${current === 0
      ? 'NOT EXISTS(SELECT 1 FROM mcs_auto_policy_versions WHERE policy_id=?)'
      : request.action === 'approve'
        ? 'EXISTS(SELECT 1 FROM mcs_auto_policy_versions WHERE policy_id=? AND policy_revision=? AND active=1)'
        : 'EXISTS(SELECT 1 FROM mcs_auto_policy_versions WHERE policy_id=? AND policy_revision=? AND active=1 AND policy_sha256=?)'})
    AND NOT EXISTS(SELECT 1 FROM mcs_auto_policy_actions WHERE tenant_id=? AND request_id=?)`;
  const guardArgs = current === 0 ? [request.preview_id, policy.policy_id, s.tenant, request.request_id]
    : request.action === 'approve'
      ? [request.preview_id, policy.policy_id, current, s.tenant, request.request_id]
      : [request.preview_id, policy.policy_id, current, policySha, s.tenant, request.request_id];
  try {
    await repo.commit(s.tenant, autoAttemptId(), now, 'policy_action', guard, guardArgs, writes,
      { admin: policyAuth(s, admin, env, now), audit: { action: request.action === 'approve' ? 'MCS_AUTO_POLICY_APPROVED' : 'MCS_AUTO_POLICY_REVOKED', resource: policy.policy_id } });
  } catch (error) {
    const done = await storedAction(repo, s.tenant, request.request_id);
    if (done) {
      check(done.body_sha256 === requestSha, 409, 'ACTION_CONFLICT');
      return JSON.parse(done.receipt_raw);
    }
    throw error;
  }
  return receipt;
}
