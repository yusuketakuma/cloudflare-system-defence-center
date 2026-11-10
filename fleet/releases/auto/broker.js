import { HttpError, readJSON, strictJSON } from '../../../src/security.js';
import { boundary, scope, response, verifyDevice } from '../../crypto.js';
import { resolveDeviceScope } from '../../tenancy.js';
import { AutoRepository } from './repository.js';
import { issueConsentPreview, confirmConsent, revokeConsent, proposeEnrollment } from './consent.js';
import { previewPolicy, actionPolicy } from './admin.js';
import { createPlatformLogObserver, reportPlatformFailure } from '../../diagnostics/platform-logs.js';

// CEN03: v3 auto routeは全flag既定OFF。MCS_AUTO_ENABLEDがdevice面、
// MCS_AUTO_ENROLLMENT_ENABLEDがconsent/enrollment面を開く。OFF時はroute非公開(404)。
function enabled(env, enrollment = false) {
  if (env.MCS_AUTO_ENABLED !== 'true' || (enrollment && env.MCS_AUTO_ENROLLMENT_ENABLED !== 'true'))
    throw new HttpError(404, 'NOT_FOUND');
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

const DEVICE_ROUTES = {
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
      enabled(env, true); scope(env);
      if (request.method !== 'POST' || request.headers.has('range') || !Object.hasOwn(DEVICE_ROUTES, path))
        throw new HttpError(404, 'NOT_FOUND');
      const { raw, body } = await readJSON(request), now = clock();
      if (raw[0] === 239 && raw[1] === 187 && raw[2] === 191) throw new HttpError(400, 'INVALID_JSON');
      const s = await resolveDeviceScope(env.FLEET_DB, { device_id: request.headers.get('x-sdc-device'), key_id: request.headers.get('x-sdc-key-id') }, env);
      if (s.environment !== env.ENVIRONMENT) throw new HttpError(403, 'SCOPE_DENIED');
      const repo = new AutoRepository(env.FLEET_DB, clock, { tenant: s.tenant, globalLimits: true });
      const auth = await verifyDevice(request, raw, env, s, repo, now);
      auth.allowed = "d.state='active' AND c.status='active' AND d.installation_id=? AND d.environment=?";
      auth.allowedArgs = [s.installation, s.environment];
      const data = await DEVICE_ROUTES[path](body, { repo, s, auth, now, signing: autoSigning(env) });
      return response(200, data, id);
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
};

/** Console admin mutation面。identityはaccessIdentity+verifyCSRF済みの{issuer,subject,expiresAt,csrfExpiresAt}。 */
export async function autoAdminMutation(path, body, env, s, repo, admin, id, now) {
  enabled(env, true);
  const handler = ADMIN_ROUTES[path];
  if (!handler) throw new HttpError(400, 'UNKNOWN_ROUTE');
  const auto = repo instanceof AutoRepository ? repo : new AutoRepository(env.FLEET_DB, repo.now, { tenant: s.tenant, globalLimits: true });
  const data = await handler(body, { repo: auto, s, admin, now, env });
  return { status: 200, data };
}

export default createAutoBroker();
