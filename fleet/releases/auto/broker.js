import { HttpError, readJSON, strictJSON } from '../../../src/security.js';
import { boundary, scope, response, verifyDevice } from '../../crypto.js';
import { credentialRealmGuard, resolveDeviceScope, tenantRealmGuard } from '../../tenancy.js';
import { AutoRepository } from './repository.js';
import { issueConsentPreview, confirmConsent, revokeConsent, proposeEnrollment } from './consent.js';
import { previewPolicy, actionPolicy } from './admin.js';
import { createRollout, readRollouts, previewRollout, rolloutAction } from './rollout.js';
import { registerAcceptance } from './acceptance.js';
import { selectRelease, metadataRelease, startRelease, statusRelease, cancelPrestart, resultRelease, healthRelease, artifactRelease } from './releases.js';
import { createPlatformLogObserver, reportPlatformFailure } from '../../diagnostics/platform-logs.js';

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
  const handler = ADMIN_ROUTES[path];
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
  const data = await handler(body, { repo: wrapped, s, admin, now, env });
  return { status: 200, data };
}

export default createAutoBroker();
