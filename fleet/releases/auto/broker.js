import { HttpError, readJSON, strictJSON } from '../../../src/security.js';
import { boundary, scope, response, verifyDevice } from '../../crypto.js';
import { credentialRealmGuard, resolveDeviceScope, tenantRealmGuard } from '../../tenancy.js';
import { AutoRepository } from './repository.js';
import { issueConsentPreview, confirmConsent, revokeConsent, proposeEnrollment } from './consent.js';
import { previewPolicy, actionPolicy } from './admin.js';
import { publicationAdminAction } from './publication.js';
import { createRollout, readRollouts, previewRollout, rolloutAction } from './rollout.js';
import { registerAcceptance } from './acceptance.js';
import { selectRelease, metadataRelease, startRelease, statusRelease, cancelPrestart, resultRelease, healthRelease, artifactRelease } from './releases.js';
import { createPlatformLogObserver, reportPlatformFailure } from '../../diagnostics/platform-logs.js';
import { AUTO_ERROR_SCHEMA } from './contracts.js';

// CEN03: v3 auto routeは全flag既定OFF。MCS_AUTO_ENABLEDがdevice面、
// MCS_AUTO_ENROLLMENT_ENABLEDがconsent/enrollment面を開く。OFF時はroute非公開(404)。
// 既存SUPPORT_ENABLED/RELEASE_ENABLEDとREALM_EPOCH設定も必須で、
// RELEASE_APPLY_ENABLEDでは代替しない。realm quarantineはcredentialRealmGuardが
// commit毎に再検査し、flag OFF後の過去結果受領は別経路の限定認証で扱う。
const REALM_EPOCH_FORMAT = /^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/;

// v3 contract文書はrequest_idを業務相関の正本として持つため、transport用idを注入しない。
// fleet/crypto.jsはprovision契約の凍結sourceなので、v3側で応答を分ける。
export function contractResponse(status, data) {
  return Response.json(data, { status, headers: { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'content-security-policy': "default-src 'none'; frame-ancestors 'none'" } });
}
function enabled(env, { enrollment = false, receipt = false } = {}) {
  // CEN03: MCS_AUTO_ENABLED OFF後も、発行済みoperationのresult/status/health/
  // cancel-prestartは現行の有効credentialによる限定認証で受領を続ける
  // (receipt=trueの経路のみ)。新START権限は発行しない。
  const auto = env.MCS_AUTO_ENABLED === 'true';
  if ((!auto && !receipt) || env.SUPPORT_ENABLED !== 'true' || env.RELEASE_ENABLED !== 'true'
    || (enrollment && env.MCS_AUTO_ENROLLMENT_ENABLED !== 'true'))
    throw new HttpError(404, 'NOT_FOUND');
  if (typeof env.REALM_EPOCH !== 'string' || !REALM_EPOCH_FORMAT.test(env.REALM_EPOCH))
    throw new HttpError(503, 'CONFIG_UNAVAILABLE');
}

function autoSigning(env) {
  try {
    const kid = env.MCS_AUTO_SIGNING_KID, privateRaw = env.MCS_AUTO_PRIVATE_KEY, pinsRaw = env.MCS_AUTO_PINNED_KEYS;
    if (typeof kid !== 'string' || typeof privateRaw !== 'string' || privateRaw.length > 8192
      || typeof pinsRaw !== 'string' || pinsRaw.length > 16384) throw new Error();
    const privateJwk = strictJSON(privateRaw), pins = strictJSON(pinsRaw);
    if (!privateJwk || typeof privateJwk !== 'object' || !Array.isArray(pins) || pins.length < 1 || pins.length > 8) throw new Error();
    return { kid, privateJwk, pins };
  } catch { throw new HttpError(503, 'MCS_AUTO_SIGNING_UNAVAILABLE'); }
}

const CONSENT_ROUTES = new Set(['/v3/mcs/releases/consent-preview', '/v3/mcs/releases/consent-confirm', '/v3/mcs/releases/consent-revoke']);
const RECEIPT_ROUTES = new Set(['/v3/mcs/releases/status', '/v3/mcs/releases/cancel-prestart', '/v3/mcs/releases/result', '/v3/mcs/releases/health']);

// 03_CONTRACTS: device routeのerror応答は mcs.release-error.v3 のclosed object。
// 内部codeはdeviceへ出さず、spec §6の固定enumへ写像する。未定義codeはstatusで
// 保守的に倒す(5xx=STORAGE_UNKNOWN、それ以外=CONTRACT_INVALID)。
const DEVICE_ERROR_PREFIX = '/v3/mcs/releases/';
const AUTO_ERROR_MAP = {
  UNAUTHENTICATED: 'SIGNATURE_INVALID', SCOPE_DENIED: 'SCOPE_MISMATCH', ORIGIN_DENIED: 'SCOPE_MISMATCH',
  INVALID_JSON: 'CONTRACT_INVALID', INVALID_FIELDS: 'CONTRACT_INVALID', CONTRACT_INVALID: 'CONTRACT_INVALID',
  UNKNOWN_ROUTE: 'CONTRACT_INVALID', NOT_FOUND: 'CONTRACT_INVALID', EMPTY_BODY: 'CONTRACT_INVALID',
  BODY_TOO_LARGE: 'CONTRACT_INVALID', UNSUPPORTED_ENCODING: 'CONTRACT_INVALID', UNSUPPORTED_MEDIA: 'CONTRACT_INVALID',
  AUTH_UNAVAILABLE: 'STORAGE_UNKNOWN',
  KEY_UNAVAILABLE: 'STORAGE_UNKNOWN', CONFIG_UNAVAILABLE: 'STORAGE_UNKNOWN', STORAGE_UNAVAILABLE: 'STORAGE_UNKNOWN',
  MCS_AUTO_OBJECT_STORE_UNAVAILABLE: 'STORAGE_UNKNOWN', MCS_AUTO_SIGNING_UNAVAILABLE: 'STORAGE_UNKNOWN',
  GRANT_MISSING: 'STORAGE_UNKNOWN', OFFER_INVALID: 'STORAGE_UNKNOWN',
  ENROLLMENT_NOT_FOUND: 'CONSENT_REQUIRED', POLICY_NOT_FOUND: 'CONSENT_REQUIRED',
  PROPOSAL_NOT_FOUND: 'CONSENT_REQUIRED', PREVIEW_NOT_FOUND: 'CONSENT_REQUIRED',
  RELEASE_NOT_FOUND: 'PUBLICATION_UNVERIFIED', METADATA_NOT_FOUND: 'PUBLICATION_UNVERIFIED',
  PUBLICATION_INVALID: 'PUBLICATION_UNVERIFIED',
  ARTIFACT_NOT_FOUND: 'OBJECT_INCOMPLETE', OPERATION_NOT_FOUND: 'CONTRACT_INVALID',
  POLICY_HOLD: 'CONSENT_REQUIRED', ENROLLMENT_STATE: 'CONSENT_REQUIRED', POLICY_EXPIRED: 'CONSENT_REQUIRED',
  PREVIEW_EXPIRED: 'CONSENT_REQUIRED', RECEIPT_EXPIRED: 'CONSENT_REQUIRED',
  PROFILE_MISMATCH: 'PROFILE_UNQUALIFIED', PROFILE_UNAVAILABLE: 'PROFILE_UNQUALIFIED', PROFILE_UNQUALIFIED: 'PROFILE_UNQUALIFIED',
  CONSENT_MISMATCH: 'CONTRACT_INVALID', PREVIEW_MISMATCH: 'CONTRACT_INVALID', PROPOSAL_MISMATCH: 'CONTRACT_INVALID',
  POLICY_STALE: 'CONTRACT_INVALID', BINDING_MISMATCH: 'CONTRACT_INVALID', PREFLIGHT_MISMATCH: 'CONTRACT_INVALID',
  ATTEMPT_MISMATCH: 'CONTRACT_INVALID', OUTCOME_INCONSISTENT: 'CONTRACT_INVALID',
  SELECT_CONFLICT: 'CONTRACT_INVALID', START_CONFLICT: 'CONTRACT_INVALID', RESULT_CONFLICT: 'CONTRACT_INVALID',
  ABORT_CONFLICT: 'CONTRACT_INVALID', HEALTH_CONFLICT: 'CONTRACT_INVALID', HEALTH_STALE: 'CONTRACT_INVALID',
  REPORT_SEQUENCE_CONFLICT: 'CONTRACT_INVALID', REVISION_CONFLICT: 'CONTRACT_INVALID',
  PROPOSAL_CONFLICT: 'CONTRACT_INVALID', PREVIEW_CONFLICT: 'CONTRACT_INVALID',
  CONFIRM_CONFLICT: 'CONTRACT_INVALID', REVOKE_CONFLICT: 'CONTRACT_INVALID',
  ATTEMPT_CONSUMED: 'ATTEMPT_SPENT', ALREADY_STARTED: 'ATTEMPT_SPENT',
  OPERATION_STATE: 'CONTRACT_INVALID', START_PENDING: 'PREPARE_BUSY',
  ROLLOUT_NOT_FOUND: 'ROLLOUT_CONFLICT', WAVE_INACTIVE: 'ROLLOUT_CONFLICT', CANARY_SOAK: 'ROLLOUT_CONFLICT',
  WINDOW_CLOSED: 'OUTSIDE_WINDOW', METADATA_TOO_LARGE: 'RESOURCE_LIMIT_HOLD',
  ARTIFACT_MISMATCH: 'CONTRACT_INVALID', ARTIFACT_INVALID: 'OBJECT_INCOMPLETE',
  ARTIFACT_INCOMPLETE: 'OBJECT_INCOMPLETE', ARTIFACT_MISSING: 'OBJECT_INCOMPLETE', ARTIFACT_CORRUPT: 'STORAGE_UNKNOWN',
};
function autoErrorBody(error) {
  const status = error instanceof HttpError ? error.status : 503;
  const mapped = error instanceof HttpError ? AUTO_ERROR_MAP[error.code] : undefined;
  return { schema_version: AUTO_ERROR_SCHEMA, code: mapped ?? (status >= 500 ? 'STORAGE_UNKNOWN' : 'CONTRACT_INVALID'), retry_after_ms: 0 };
}

const DEVICE_ROUTES = {
  '/v3/mcs/releases/select': selectRelease,
  '/v3/mcs/releases/metadata': metadataRelease,
  '/v3/mcs/releases/start': startRelease,
  '/v3/mcs/releases/status': statusRelease,
  '/v3/mcs/releases/cancel-prestart': cancelPrestart,
  '/v3/mcs/releases/result': resultRelease,
  '/v3/mcs/releases/health': healthRelease,
  '/v3/mcs/releases/artifact': artifactRelease,
  '/v3/mcs/releases/consent-preview': issueConsentPreview,
  '/v3/mcs/releases/consent-confirm': confirmConsent,
  '/v3/mcs/releases/consent-revoke': revokeConsent,
};

export function createAutoBroker(clock = () => Date.now(), { observer = createPlatformLogObserver() } = {}) {
  return { async fetch(request, env) {
    const id = crypto.randomUUID();
    // boundary失敗時もdevice route判定できるようpathnameだけは安全に読む。
    const deviceRoute = (() => { try { return new URL(request.url).pathname.startsWith(DEVICE_ERROR_PREFIX); } catch { return false; } })();
    try {
      const path = boundary(request, env, 'SUPPORT_HOST');
      if (!path.startsWith('/v3/mcs/')) throw new HttpError(404, 'NOT_FOUND');
      scope(env);
      if (request.method !== 'POST' || request.headers.has('range') || !Object.hasOwn(DEVICE_ROUTES, path))
        throw new HttpError(404, 'NOT_FOUND');
      enabled(env, { enrollment: CONSENT_ROUTES.has(path), receipt: RECEIPT_ROUTES.has(path) });
      const { raw, body } = await readJSON(request), now = clock();
      if (raw[0] === 239 && raw[1] === 187 && raw[2] === 191) throw new HttpError(400, 'INVALID_JSON');
      const s = await resolveDeviceScope(env.FLEET_DB, { device_id: request.headers.get('x-sdc-device'), key_id: request.headers.get('x-sdc-key-id') }, env);
      if (s.environment !== env.ENVIRONMENT) throw new HttpError(403, 'SCOPE_DENIED');
      const repo = new AutoRepository(env.FLEET_DB, clock, { tenant: s.tenant, globalLimits: true });
      const auth = await verifyDevice(request, raw, env, s, repo, now);
      // replay/read経路はcommit guardを通らないため、失効credential・停止deviceが
      // 既受領envelope/receiptを再取得するのを認証時点で遮断する。auto経路の書込みは
      // 全て d.state='active' AND c.status='active' を要求する(ingest経路の
      // prepared/retiring graceは別brokerのallowed句が担う)。
      if (auth.credential.status !== 'active' || auth.credential.device_state !== 'active')
        throw new HttpError(401, 'UNAUTHENTICATED');
      auth.allowed = "d.state='active' AND c.status='active' AND d.installation_id=? AND d.environment=?";
      auth.allowedArgs = [s.installation, s.environment];
      // CEN03: 既存realm gate(quarantine=0・realm_epoch一致)を全device commitへ維持する。
      auth.realmGuard = credentialRealmGuard(env, s);
      const data = await DEVICE_ROUTES[path](body, { repo, s, auth, now, signing: autoSigning(env), store: env.MCS_AUTO_OBJECT_STORE });
      // 署名envelopeは閉じた契約文書。transport用request_idを外側へ足さない。
      // artifact等のbinary経路はhandlerがResponseを直接返す。
      return data instanceof Response ? data : contractResponse(200, data);
    } catch (error) {
      await reportPlatformFailure(observer, 'mcs-auto', error, env, clock());
      if (deviceRoute) return contractResponse(error instanceof HttpError ? error.status : 503, autoErrorBody(error));
      return response(error instanceof HttpError ? error.status : 503,
        { code: error instanceof HttpError ? error.code : 'MCS_AUTO_UNAVAILABLE' }, id);
    }
  } };
}

const ADMIN_ROUTES = {
  '/admin/v3/mcs/enrollments/propose': proposeEnrollment,
  '/admin/v3/mcs/policies/preview': previewPolicy,
  '/admin/v3/mcs/policies/approve': actionPolicy,
  '/admin/v3/mcs/policies/revoke': actionPolicy,
  '/admin/v3/mcs/rollouts/create': createRollout,
  '/admin/v3/mcs/rollouts/read': readRollouts,
  '/admin/v3/mcs/rollouts/preview': previewRollout,
  '/admin/v3/mcs/rollouts/activate': rolloutAction,
  '/admin/v3/mcs/rollouts/advance': rolloutAction,
  '/admin/v3/mcs/rollouts/pause': rolloutAction,
  '/admin/v3/mcs/rollouts/resume': rolloutAction,
  '/admin/v3/mcs/rollouts/cancel': rolloutAction,
  '/admin/v3/mcs/rollouts/exclude-unstarted': rolloutAction,
  '/admin/v3/mcs/acceptances/register': registerAcceptance,
};

// SEM08/AT019: publicationのoperator suspend/resume。publication_idはpath引数で、
// wire契約未定義のためbodyは{action_id}のみ。flagはpublications prefixで
// MCS_PUBLICATION_ENABLEDに自動分類される。
const PUBLICATION_ADMIN = /^\/admin\/v3\/mcs\/publications\/([^/]+)\/(suspend|resume)$/;

// CEN03: realm quarantineをauto admin commitへも一律適用する。
// support brokerのprovisionDeviceGuard包みと同じく、guardへANDするだけでhandler個別条件は変えない。
// tenantRealmGuardがinitialized/quarantine/realm_epochとcustomer contract条件を担う。

/** Console admin mutation面。identityはaccessIdentity+verifyCSRF済みの{issuer,subject,expiresAt,csrfExpiresAt}。 */
export async function autoAdminMutation(path, body, env, s, repo, admin, id, now) {
  // CEN03: admin面も面別flag。rollout/policyはMCS_ROLLOUT_ENABLED、publicationは
  // MCS_PUBLICATION_ENABLED、enrollmentはMCS_AUTO_ENROLLMENT_ENABLED、残りは
  // MCS_AUTO_ENABLED。SUPPORT/RELEASE_ENABLEDとrealm検査はenabled()が共通で課す。
  const flag = path.startsWith('/admin/v3/mcs/rollouts/') || path.startsWith('/admin/v3/mcs/policies/') ? 'MCS_ROLLOUT_ENABLED'
    : path.startsWith('/admin/v3/mcs/publications/') || path.startsWith('/admin/v3/mcs/acceptances/') ? 'MCS_PUBLICATION_ENABLED'
    : path.startsWith('/admin/v3/mcs/enrollments/') ? 'MCS_AUTO_ENROLLMENT_ENABLED'
    : 'MCS_AUTO_ENABLED';
  enabled(env, { enrollment: flag === 'MCS_AUTO_ENROLLMENT_ENABLED' });
  if (env[flag] !== 'true') throw new HttpError(404, 'NOT_FOUND');
  const pubAdmin = PUBLICATION_ADMIN.exec(path);
  const handler = pubAdmin ? publicationAdminAction : ADMIN_ROUTES[path];
  if (!handler) throw new HttpError(400, 'UNKNOWN_ROUTE');
  const auto = repo instanceof AutoRepository ? repo : new AutoRepository(env.FLEET_DB, repo.now, { tenant: s.tenant, globalLimits: true });
  const realm = tenantRealmGuard(env, s);
  // 入口でrealm状態を読取り拒否し、commit guard側でも同条件を再検査する(race安全)。
  if (!await auto.db.prepare(`SELECT 1 AS ok WHERE ${realm.sql}`).bind(...realm.args).first())
    throw new HttpError(403, 'SCOPE_DENIED');
  const commit = auto.commit.bind(auto);
  const wrapped = Object.create(auto);
  wrapped.commit = (tenant, cid, cn, code, guard, args, writes, options) =>
    commit(tenant, cid, cn, code, `(${guard}) AND (${realm.sql})`, [...args, ...realm.args], writes, options);
  const data = await handler(body, { repo: wrapped, s, admin, now, env,
    publicationId: pubAdmin?.[1], action: pubAdmin?.[2] });
  return { status: 200, data };
}

export default createAutoBroker();
