import { HttpError, strictJSON } from '../../../src/security.js';
import { hashAutoV3 } from './contracts.js';

// CEN09/PUB §7: GitHub Actions OIDC tokenの厳格検証。issuer/JWKSは固定origin、
// claim集合は仕様の必須項目に限定し、未検証tokenのURLで鍵を取得しない。
// workflow_shaの承認closure照合は呼出側がresolveWorkflowDigest seamで行う
// (GitHub API経路は未結線・fail-closed)。
const ISSUER = 'https://token.actions.githubusercontent.com';
const JWKS_URL = ISSUER + '/.well-known/jwks';
const text = new TextEncoder();
const encoder = new TextEncoder();

function decode(value) {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('JWT');
  const b64 = value.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - value.length % 4) % 4);
  return Uint8Array.from(atob(b64), c => c.charCodeAt(0));
}

const CLAIM_STRINGS = ['repository_id', 'repository_owner_id', 'workflow_ref', 'workflow_sha',
  'run_id', 'run_attempt', 'event_name', 'ref', 'environment', 'runner_environment'];

// fetcherをキーにするWeakMapの短期キャッシュ。kid不一致またはTTL切れの時のみ再取得する。
// fetcher差し替え(テスト等)で自動的にエントリが分離・解放される。
const jwksCache = new WeakMap();
const JWKS_TTL_MS = 300000, JWKS_REFETCH_MS = 60000, JWKS_STALE_MS = 600000;
async function fetchJwks(fetcher, now, kid, { force = false } = {}) {
  const cached = jwksCache.get(fetcher);
  // kid既知→キャッシュ応答。kid未知は直近取得から60秒未満なら再取得しない(fetch誘発の抑制)。
  if (!force && cached && cached.expiry > now && ((!kid || cached.jwks.keys?.some(k => k.kid === kid)) || now - cached.lastFetch < JWKS_REFETCH_MS)) return { jwks: cached.jwks, fresh: false };
  const controller = new AbortController(), timer = setTimeout(() => controller.abort(), 10000);
  try {
    const r = await fetcher(JWKS_URL, { redirect: 'manual', signal: controller.signal, headers: { accept: 'application/json' } });
    if (!r.ok || !r.body) throw new Error('JWKS');
    const reader = r.body.getReader(); let length = 0; const chunks = [];
    try {
      for (;;) {
        const { value, done } = await reader.read(); if (done) break;
        length += value.length; if (length > 16384) { reader.cancel().catch(() => {}); throw new Error('JWKS'); }
        chunks.push(value);
      }
    } finally { reader.releaseLock(); }
    const all = new Uint8Array(length); let offset = 0;
    for (const c of chunks) { all.set(c, offset); offset += c.length; }
    const jwks = strictJSON(new TextDecoder('utf-8', { fatal: true }).decode(all));
    jwksCache.set(fetcher, { jwks, expiry: now + JWKS_TTL_MS, lastFetch: now });
    return { jwks, fresh: true };
  } catch (e) {
    clearTimeout(timer);
    if (cached && now - cached.lastFetch < JWKS_STALE_MS) return { jwks: cached.jwks, fresh: false };
    throw new HttpError(503, 'PUBLISHER_OIDC_UNAVAILABLE');
  } finally { clearTimeout(timer); }
}

function claimString(claims, name) {
  const v = claims[name];
  return typeof v === 'string' && v.length > 0 && v.length <= 512 ? v : null;
}

/**
 * Authorization: Bearer <GitHub OIDC JWT>を検証し、publisher identityを返す。
 * env必須: MCS_PUBLISHER_REPOSITORY_ID, MCS_PUBLISHER_OWNER_ID,
 *   MCS_PUBLISHER_OIDC_AUDIENCE, MCS_PUBLISHER_ALLOWED_REFS(comma区切り、既定main),
 *   MCS_PUBLISHER_ENVIRONMENT(既定mcs-release-publish)。
 * env任意: MCS_PUBLISHER_WORKFLOW_REFS(comma区切り)。設定時はworkflow_refが完全一致するworkflowだけを許可し、
 *   同じcommit内の別workflowが同じenvironmentを使ってもpublisherになれないようにする。
 * opts.resolveWorkflowDigest(workflow_sha)は承認closure digestを返すseam。
 * 未設定ならworkflow closure照合を行わずtoken検証済みclaimを返すのではなく
 * fail-closedで拒否する(closure未検証のpublishを許可しない)。
 */
export async function verifyPublisherOidc(request, env, now, { fetcher = fetch, resolveWorkflowDigest } = {}) {
  try {
    const expected = {
      repository_id: env.MCS_PUBLISHER_REPOSITORY_ID,
      owner_id: env.MCS_PUBLISHER_OWNER_ID,
      audience: env.MCS_PUBLISHER_OIDC_AUDIENCE,
      environment: env.MCS_PUBLISHER_ENVIRONMENT || 'mcs-release-publish',
    };
    if (typeof expected.repository_id !== 'string' || !/^\d+$/.test(expected.repository_id)
      || typeof expected.owner_id !== 'string' || !/^\d+$/.test(expected.owner_id)
      || typeof expected.audience !== 'string' || !expected.audience || expected.audience.length > 256
      || typeof env.MCS_PUBLISHER_WORKFLOW_CLOSURE_SHA256 !== 'string'
      || !/^[0-9a-f]{64}$/.test(env.MCS_PUBLISHER_WORKFLOW_CLOSURE_SHA256))
      throw new HttpError(503, 'PUBLISHER_OIDC_UNAVAILABLE');
    const allowedRefs = typeof env.MCS_PUBLISHER_ALLOWED_REFS === 'string' && env.MCS_PUBLISHER_ALLOWED_REFS
      ? env.MCS_PUBLISHER_ALLOWED_REFS.split(',').map(s => s.trim()).filter(Boolean) : ['refs/heads/main'];
    const allowedWorkflows = typeof env.MCS_PUBLISHER_WORKFLOW_REFS === 'string' && env.MCS_PUBLISHER_WORKFLOW_REFS
      ? env.MCS_PUBLISHER_WORKFLOW_REFS.split(',').map(s => s.trim()).filter(Boolean) : null;
    const header = request.headers.get('authorization');
    const token = typeof header === 'string' && header.startsWith('Bearer ') ? header.slice(7) : null;
    if (!token || token.length > 8192 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token))
      throw new Error('JWT');
    const parts = token.split('.');
    const jwtHeader = strictJSON(new TextDecoder('utf-8', { fatal: true }).decode(decode(parts[0])));
    const claims = strictJSON(new TextDecoder('utf-8', { fatal: true }).decode(decode(parts[1])));
    if (jwtHeader.alg !== 'RS256' || typeof jwtHeader.kid !== 'string' || jwtHeader.kid.length > 128
      || claims.iss !== ISSUER
      || (typeof claims.aud === 'string' ? claims.aud !== expected.audience
        : !(Array.isArray(claims.aud) && claims.aud.includes(expected.audience)))
      || !Number.isSafeInteger(claims.exp) || !Number.isSafeInteger(claims.iat) || !Number.isSafeInteger(claims.nbf)
      || claims.exp * 1000 <= now || claims.nbf * 1000 > now || claims.iat * 1000 > now + 60000)
      throw new Error('JWT');
    for (const name of CLAIM_STRINGS) if (claimString(claims, name) === null) throw new Error('JWT');
    if (claims.repository_id !== expected.repository_id || claims.repository_owner_id !== expected.owner_id
      || !allowedRefs.includes(claims.ref) || claims.environment !== expected.environment
      || (allowedWorkflows && !allowedWorkflows.includes(claims.workflow_ref))
      || claims.runner_environment !== 'github-hosted'
      || !['workflow_run', 'workflow_dispatch'].includes(claims.event_name)) throw new Error('JWT');
    // reusable workflow使用時のみjob_workflow_*を検証する(存在を仮定しない)。
    const hasJobRef = claims.job_workflow_ref !== undefined || claims.job_workflow_sha !== undefined;
    if (hasJobRef && (claimString(claims, 'job_workflow_ref') === null || claimString(claims, 'job_workflow_sha') === null))
      throw new Error('JWT');
    const fetched = await fetchJwks(fetcher, now, jwtHeader.kid);
    const findJwk = ks => ks.keys?.find(k => k.kid === jwtHeader.kid && k.kty === 'RSA' && (!k.alg || k.alg === 'RS256') && (!k.use || k.use === 'sig'));
    const verifyWith = async jwk => {
      const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
      return crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, decode(parts[2]), text.encode(parts[0] + '.' + parts[1]));
    };
    let jwk = findJwk(fetched.jwks);
    if (!(jwk && await verifyWith(jwk))) {
      // 鍵更新(同kidで材料更新)のみ再取得を許す。kid不在はREFETCH間隔に委ねる。
      if (fetched.fresh || !jwk) throw new Error('JWT');
      const retried = await fetchJwks(fetcher, now, jwtHeader.kid, { force: true });
      jwk = findJwk(retried.jwks);
      if (!jwk || !await verifyWith(jwk)) throw new Error('JWT');
    }
    // 署名検証済みclaimのworkflow_shaだけをclosure照合へ渡す。
    if (typeof resolveWorkflowDigest !== 'function') throw new HttpError(503, 'PUBLISHER_OIDC_UNAVAILABLE');
    const closure = await resolveWorkflowDigest(claims.workflow_sha);
    if (typeof closure !== 'string' || !/^[0-9a-f]{64}$/.test(closure)
      || closure !== env.MCS_PUBLISHER_WORKFLOW_CLOSURE_SHA256) throw new Error('JWT');
    const publisherIdentity = await hashAutoV3('publisher-identity', {
      repository_id: claims.repository_id, workflow_ref: claims.workflow_ref, environment: claims.environment,
    });
    return { publisherIdentity, claims,
      jti: typeof claims.jti === 'string' && claims.jti.length <= 256 ? claims.jti : null };
  } catch (e) { if (e instanceof HttpError) throw e; throw new HttpError(401, 'PUBLISHER_OIDC_DENIED'); }
}
