import { HttpError, strictJSON } from '../../../src/security.js';
import { canonical } from '../../support/contracts.js';
import { hashAutoV3, canonicalAuto, validateAutoValue } from './contracts.js';
import { signAutoPayload } from './signatures.js';
import { autoAttemptId } from './repository.js';
import { policyPermitted, policyAuth } from './admin.js';

// C4 materials: ReleaseAcceptanceの中央登録・保管。受入票はcommit外の署名文書で
// target SHAへ束縛され、collector/管理面の申告を中央がSEM04意味検査した上で
// mcs-release-acceptance-v3 purposeで署名し不変表へ保存する。finalizeの
// resolveAcceptanceはこの表をacceptance_idで読む。承認identityは登録者の
// 実認証からactor_refとして記録し、文書内approved_actorは署名対象の一部として
// そのまま検証する(中央が事後改変しない)。
const check = (ok, status = 400, code = 'CONTRACT_INVALID') => { if (!ok) throw new HttpError(status, code); };
const LANES = ['lint-test', 'hygiene', 'standalone-sdk', 'incident-gates', 'macos', 'hermes-integration'];

const acceptanceRow = (repo, id) => repo.db.prepare('SELECT * FROM mcs_auto_acceptances WHERE acceptance_id=?').bind(id).first();

function semantics(acceptance, now) {
  const lanes = acceptance.lanes;
  check(lanes.length === 6 && new Set(lanes.map(l => l.lane)).size === 6
    && LANES.every(name => lanes.some(l => l.lane === name)), 400, 'ACCEPTANCE_LANES');
  check(acceptance.unresolved_product_failures.length === 0, 400, 'ACCEPTANCE_LANES');
  check(Number.isSafeInteger(acceptance.accepted_at) && acceptance.accepted_at <= now + 60000, 400, 'ACCEPTANCE_TIME');
  // SEM04: 対象SHA一致 — executed/local_equivalentは受入対象commit、reusedは証拠出所
  // (reused_from_commit)と一致(公式composed例の形状)。executedなのに未実行理由を持つlaneは矛盾として拒否。
  check(lanes.every(l => (l.coverage === 'reused'
      ? l.source_commit === l.reused_from_commit
      : l.source_commit === acceptance.source.commit)
    && (l.coverage !== 'executed' || l.unexecuted_reason === null)), 400, 'ACCEPTANCE_LANES');
  if (acceptance.mode === 'full_run') {
    // SEM05: 全lane executed/success・job証拠あり・未実行0
    check(lanes.every(l => l.measured_result === 'success' && l.coverage === 'executed'
      && l.job_ref !== null), 400, 'ACCEPTANCE_LANES');
  } else {
    // SEM06 composed: failureは解消証拠、reusedは元SHA+影響レビュー、local_equivalentは実測success
    check(lanes.every(l =>
      (l.measured_result !== 'failure' || l.resolution_evidence_sha256 !== null)
      && (l.coverage !== 'reused' || (l.reused_from_commit !== null && l.impact_review_sha256 !== null))
      && (l.coverage !== 'local_equivalent' || l.measured_result === 'success')), 400, 'ACCEPTANCE_LANES');
  }
}

async function storeAcceptance(body, { repo, now, env, actor, guard, machine = false }) {
  check(body && typeof body === 'object' && !Array.isArray(body), 400, 'CONTRACT_INVALID');
  const requestId = typeof body.request_id === 'string' && body.request_id.length >= 1 && body.request_id.length <= 128
    ? body.request_id : null;
  check(requestId !== null, 400, 'CONTRACT_INVALID');
  const acceptance = validateAutoValue(body.acceptance, { definition: 'ReleaseAcceptance' });
  semantics(acceptance, now);
  // GitHub OIDC collectorはfull_runだけを登録できる。composed受入は人の管理面に残す。
  check(!machine || acceptance.mode === 'full_run', 403, 'ACCEPTANCE_MODE_DENIED');
  const acceptanceSha = await hashAutoV3('release-acceptance', acceptance);
  const prior = await acceptanceRow(repo, acceptance.acceptance_id);
  if (prior) {
    check(prior.acceptance_sha256 === acceptanceSha, 409, 'ACCEPTANCE_CONFLICT');
    return { schema_version: 'mcs.acceptance-register-receipt.v3', request_id: requestId,
      acceptance_id: acceptance.acceptance_id, acceptance_sha256: acceptanceSha,
      envelope: validateAutoValue(JSON.parse(prior.envelope_raw), { definition: 'SignedEnvelope' }), replayed: true };
  }
  let signing;
  try {
    signing = { kid: env.MCS_AUTO_SIGNING_KID, privateJwk: strictJSON(env.MCS_AUTO_PRIVATE_KEY), pins: strictJSON(env.MCS_AUTO_PINNED_KEYS) };
    check(typeof signing.kid === 'string' && signing.privateJwk && Array.isArray(signing.pins), 503, 'MCS_AUTO_SIGNING_UNAVAILABLE');
  } catch (e) { if (e instanceof HttpError) throw e; throw new HttpError(503, 'MCS_AUTO_SIGNING_UNAVAILABLE'); }
  const envelope = await signAutoPayload(acceptance, { purpose: 'mcs-release-acceptance-v3', ...signing, now });
  const actorRef = await hashAutoV3('actor', actor);
  const acceptanceRaw = canonicalAuto(acceptance, { definition: 'ReleaseAcceptance' });
  const envelopeRaw = canonical(envelope);
  try {
    await repo.commit('self', autoAttemptId(), now, 'acceptance_register',
      `NOT EXISTS(SELECT 1 FROM mcs_auto_acceptances WHERE acceptance_id=?) AND (${guard.sql})`,
      [acceptance.acceptance_id, ...guard.args],
      [[`INSERT INTO mcs_auto_acceptances(acceptance_id,acceptance_sha256,source_commit,tag,request_id,acceptance_raw,envelope_raw,actor_ref,created_at)
        SELECT ?,?,?,?,?,?,?,?,? WHERE $COMMIT`,
        [acceptance.acceptance_id, acceptanceSha, acceptance.source.commit, acceptance.source.tag,
          requestId, acceptanceRaw, envelopeRaw, actorRef, now]]],
    { audit: { action: 'MCS_AUTO_ACCEPTANCE_REGISTER', resource: acceptance.acceptance_id } });
  } catch (error) {
    const done = await acceptanceRow(repo, acceptance.acceptance_id);
    if (done && done.acceptance_sha256 === acceptanceSha)
      return { schema_version: 'mcs.acceptance-register-receipt.v3', request_id: requestId,
        acceptance_id: acceptance.acceptance_id, acceptance_sha256: acceptanceSha,
        envelope: validateAutoValue(JSON.parse(done.envelope_raw), { definition: 'SignedEnvelope' }), replayed: true };
    throw error;
  }
  return { schema_version: 'mcs.acceptance-register-receipt.v3', request_id: requestId,
    acceptance_id: acceptance.acceptance_id, acceptance_sha256: acceptanceSha, envelope, replayed: false };
}

/** POST /admin/v3/mcs/acceptances/register: 受入票の意味検査→中央署名→不変保存。 */
export async function registerAcceptance(body, { repo, s, admin, now, env }) {
  // global release管理権限(self operator_owner+release.rollout.manage grant)を
  // policy系と同じ3層で要求する。入口read検査→commit guard再検査。
  check(await policyPermitted(repo, admin, env, now), 403, 'PERMISSION_DENIED');
  const auth = policyAuth(s, admin, env, now);
  return storeAcceptance(body, { repo, now, env,
    actor: { issuer: admin.issuer, subject: admin.subject }, guard: auth.guard });
}

/** POST /v3/mcs/publications/acceptances/register: 固定GitHub collectorのfull_run受入票を登録する。 */
export async function registerPublisherAcceptance(body, { repo, now, env, publisherIdentity, verifyAcceptance }) {
  check(typeof verifyAcceptance === 'function', 503, 'GITHUB_VERIFY_UNAVAILABLE');
  const candidate = validateAutoValue(body && body.acceptance, { definition: 'ReleaseAcceptance' });
  await verifyAcceptance(candidate);
  return storeAcceptance(body, { repo, now, env, machine: true,
    actor: { publisher_identity: publisherIdentity }, guard: { sql: '1=1', args: [] } });
}

/** POST /v3/mcs/publications/acceptances/read: publisher復旧用に登録済み受入票と署名envelopeを返す。 */
export async function readPublisherAcceptance(body, { repo }) {
  check(body && typeof body === 'object' && !Array.isArray(body), 400, 'CONTRACT_INVALID');
  const requestId = typeof body.request_id === 'string' && body.request_id.length >= 1 && body.request_id.length <= 128
    ? body.request_id : null;
  const acceptanceId = typeof body.acceptance_id === 'string' ? body.acceptance_id : null;
  check(requestId !== null && acceptanceId !== null, 400, 'CONTRACT_INVALID');
  const row = await acceptanceRow(repo, acceptanceId);
  check(row, 404, 'ACCEPTANCE_NOT_FOUND');
  const acceptance = validateAutoValue(JSON.parse(row.acceptance_raw), { definition: 'ReleaseAcceptance' });
  return { schema_version: 'mcs.acceptance-read-receipt.v3', request_id: requestId,
    acceptance_id: acceptanceId, acceptance_sha256: row.acceptance_sha256, acceptance,
    envelope: validateAutoValue(JSON.parse(row.envelope_raw), { definition: 'SignedEnvelope' }) };
}

/** finalize用resolver: acceptance_idの保存済み受入票を返す(無ければnull)。 */
export async function resolveStoredAcceptance(repo, acceptanceId) {
  const row = await acceptanceRow(repo, acceptanceId);
  return row ? JSON.parse(row.acceptance_raw) : null;
}
