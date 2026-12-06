import { HttpError, readJSON, strictJSON, digest } from '../../../src/security.js';
import { boundary, scope } from '../../crypto.js';
import { AutoRepository, autoAttemptId } from './repository.js';
import { verifyPublisherOidc } from './github-oidc.js';
import { reservePublication, finalizePublication, registerPublication, readPublicationAsset } from './publication.js';
import { githubVerifierConfig, createGithubVerifier, createGithubAcceptanceVerifier } from './github-verify.js';
import { resolveStoredAcceptance, registerPublisherAcceptance, readPublisherAcceptance } from './acceptance.js';
import { registerObjectManifest, putObjectChunk, verifyObject, CHUNK_BYTES } from './artifact-store.js';
import { hashAutoV3 } from './contracts.js';
import { createPlatformLogObserver, reportPlatformFailure } from '../../diagnostics/platform-logs.js';

// CEN09/PUB: /v3/mcs/publications/*はGitHub OIDCのみを認証とし、端末HMAC・
// Console権限・任意署名要求を受け付けない。flag MCS_PUBLICATION_ENABLED既定OFF。
// 既存SUPPORT_ENABLED/RELEASE_ENABLEDも必須。MCS_AUTO_ENABLEDには依存しない
// (publicationはrelease登録面でありdevice auto面とは独立)。
const CHUNK_PATH = /^\/v3\/mcs\/publications\/objects\/([0-9a-f]{64})\/chunks\/(\d{1,2})$/;
const JTI_MARGIN_MS = 3600000;
const check = (ok, status, code) => { if (!ok) throw new HttpError(status, code); };

function publicationEnabled(env) {
  if (env.MCS_PUBLICATION_ENABLED !== 'true' || env.SUPPORT_ENABLED !== 'true' || env.RELEASE_ENABLED !== 'true')
    throw new HttpError(404, 'NOT_FOUND');
}

function streamConfig(env) {
  try {
    const s = strictJSON(env.MCS_PUBLISHER_STREAM, 4);
    check(s && ['product', 'trust_domain', 'environment', 'stream_id'].every(k => typeof s[k] === 'string' && s[k].length > 0), 503, 'PUBLISHER_CONFIG');
    return s;
  } catch (e) { if (e instanceof HttpError) throw e; throw new HttpError(503, 'PUBLISHER_CONFIG'); }
}

function workflowMap(env) {
  if (typeof env.MCS_PUBLISHER_WORKFLOW_MAP !== 'string') return null;
  try {
    const map = strictJSON(env.MCS_PUBLISHER_WORKFLOW_MAP, 4);
    check(map && typeof map === 'object' && !Array.isArray(map), 503, 'PUBLISHER_CONFIG');
    return async sha => (typeof map[sha] === 'string' && /^[0-9a-f]{64}$/.test(map[sha]) ? map[sha] : null);
  } catch (e) { if (e instanceof HttpError) throw e; throw new HttpError(503, 'PUBLISHER_CONFIG'); }
}

function releasePolicy(env) {
  if (typeof env.MCS_PUBLISHER_RELEASE_POLICY !== 'string') return undefined;
  try { return strictJSON(env.MCS_PUBLISHER_RELEASE_POLICY, 6); }
  catch { throw new HttpError(503, 'PUBLISHER_CONFIG'); }
}

// jti冪等: 同jti+同request_hashはhandler dedupeへ委譲、同jti+別hashは409。
// 記録はtoken exp+1hまで保持し、各commitで期限切れ行を掃除する。
async function recordJti(repo, now, { jti, publisherIdentity, operation, requestHash, expiresAt }) {
  const seen = await repo.db.prepare('SELECT request_hash,expires_at FROM mcs_auto_oidc_jti WHERE jti=?').bind(jti).first();
  if (seen) {
    check(seen.request_hash === requestHash && seen.expires_at > now, 409, 'OIDC_REPLAY');
    return;
  }
  const keepUntil = Math.max(expiresAt + JTI_MARGIN_MS, now + JTI_MARGIN_MS);
  try {
    await repo.commit('self', autoAttemptId(), now, 'oidc_jti',
      'NOT EXISTS(SELECT 1 FROM mcs_auto_oidc_jti WHERE jti=?)', [jti],
      [[`INSERT INTO mcs_auto_oidc_jti(jti,publisher_identity,operation,request_hash,created_at,expires_at) VALUES(?,?,?,?,?,?)`,
        [jti, publisherIdentity, operation, requestHash, now, keepUntil]],
       [`DELETE FROM mcs_auto_oidc_jti WHERE expires_at<=? AND $COMMIT`, [now]]], {});
  } catch (error) {
    const again = await repo.db.prepare('SELECT request_hash,expires_at FROM mcs_auto_oidc_jti WHERE jti=?').bind(jti).first();
    if (again && again.request_hash === requestHash && again.expires_at > now) return;
    if (again) throw new HttpError(409, 'OIDC_REPLAY');
    throw error;
  }
}

const OPERATIONS = {
  '/v3/mcs/publications/reserve': 'reserve_publication',
  '/v3/mcs/publications/object-manifests': 'freeze_assets',
  '/v3/mcs/publications/objects/verify': 'freeze_assets',
  '/v3/mcs/publications/finalize': 'sign_release',
  '/v3/mcs/publications/register': 'register_publication',
  '/v3/mcs/publications/acceptances/register': 'register_acceptance',
  '/v3/mcs/publications/acceptances/read': 'read_acceptance',
  '/v3/mcs/publications/assets/read': 'read_assets',
};

// content-lengthの宣言がない・実際より小さい要求でも上限を超えて溜めない: 読みながら数え、超えた時点で打ち切る。
async function readChunk(request) {
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader(), parts = []; let length = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > CHUNK_BYTES) { reader.cancel().catch(() => {}); throw new HttpError(413, 'CHUNK_SIZE'); }
      parts.push(value);
    }
  } finally { reader.releaseLock(); }
  const bytes = new Uint8Array(length); let offset = 0;
  for (const part of parts) { bytes.set(part, offset); offset += part.length; }
  return bytes;
}

export function createPublicationBroker(clock = () => Date.now(), { observer = createPlatformLogObserver(), fetcher = fetch } = {}) {
  return { async fetch(request, env) {
    const id = crypto.randomUUID();
    try {
      const path = boundary(request, env, 'SUPPORT_HOST');
      if (!path.startsWith('/v3/mcs/publications/')) throw new HttpError(404, 'NOT_FOUND');
      publicationEnabled(env); scope(env);
      const chunk = request.method === 'PUT' ? CHUNK_PATH.exec(path) : null;
      const operation = chunk ? 'freeze_assets' : OPERATIONS[path];
      if (!operation || (request.method !== 'POST' && !chunk)) throw new HttpError(404, 'NOT_FOUND');
      if (chunk && request.headers.has('range')) throw new HttpError(404, 'NOT_FOUND');
      const oidc = await verifyPublisherOidc(request, env, clock(), { fetcher, resolveWorkflowDigest: workflowMap(env) });
      const repo = new AutoRepository(env.FLEET_DB, clock, { tenant: 'self', globalLimits: true });
      const now = clock();
      const store = env.MCS_AUTO_OBJECT_STORE;
      let requestHash;
      if (chunk) {
        check(store, 503, 'PUBLICATION_STORE_UNAVAILABLE');
        // 上限検査より先に全量バッファしない: 宣言されたcontent-lengthが上限超なら早期413を返す。
        const declared = request.headers.get('content-length');
        check(declared === null || (Number.isFinite(Number(declared)) && Number(declared) >= 1 && Number(declared) <= CHUNK_BYTES), 413, 'CHUNK_SIZE');
        const bytes = await readChunk(request);
        const manifestSha = request.headers.get('x-mcs-object-manifest-sha256');
        const pubId = request.headers.get('x-mcs-publication-id');
        const fencing = request.headers.get('x-mcs-fencing-token');
        const reqId = request.headers.get('x-mcs-request-id');
        check(typeof manifestSha === 'string' && typeof pubId === 'string' && typeof fencing === 'string' && typeof reqId === 'string',
          400, 'CONTRACT_INVALID');
        check(oidc.jti !== null, 401, 'PUBLISHER_OIDC_DENIED');
        requestHash = await hashAutoV3('oidc-request', { operation, path,
          sha256: await digest(bytes), publication_id: pubId, index: Number(chunk[2]) });
        await recordJti(repo, now, { jti: oidc.jti, publisherIdentity: oidc.publisherIdentity, operation, requestHash, expiresAt: oidc.claims.exp * 1000 });
        const data = await putObjectChunk({ publicationId: pubId, objectSha256: chunk[1], index: Number(chunk[2]),
          manifestSha256: manifestSha, fencingToken: Number(fencing), requestId: reqId }, bytes, { repo, store, now, publisherIdentity: oidc.publisherIdentity });
        return Response.json(data, { status: 200, headers: { 'cache-control': 'no-store' } });
      }
      const { raw, body } = await readJSON(request);
      check(oidc.jti !== null, 401, 'PUBLISHER_OIDC_DENIED');
      requestHash = await hashAutoV3('oidc-request', { operation, path, body_sha256: await digest(raw) });
      await recordJti(repo, now, { jti: oidc.jti, publisherIdentity: oidc.publisherIdentity, operation, requestHash, expiresAt: oidc.claims.exp * 1000 });
      let data, replayedHeader = null;
      if (path === '/v3/mcs/publications/reserve')
        data = await reservePublication(body, { repo, now, stream: streamConfig(env), publisherIdentity: oidc.publisherIdentity,
          publisherRepo: { repository_id: oidc.claims.repository_id, owner_id: oidc.claims.repository_owner_id } });
      else if (path === '/v3/mcs/publications/object-manifests')
        data = await registerObjectManifest(body, { repo, now, publisherIdentity: oidc.publisherIdentity });
      else if (path === '/v3/mcs/publications/objects/verify') {
        check(store, 503, 'PUBLICATION_STORE_UNAVAILABLE');
        data = await verifyObject(body, { repo, store, now, publisherIdentity: oidc.publisherIdentity });
      } else if (path === '/v3/mcs/publications/register') {
        // register_publication: GitHub API再照合はenv token/repository設定時のみ。
        // 未設定はverifyRelease未構成→handler内503 fail-closed。
        const gh = githubVerifierConfig(env);
        const verifyRelease = gh ? createGithubVerifier(gh, { fetcher }) : undefined;
        const verifierPins = {
          closure_sha256: typeof env.MCS_VERIFIER_CLOSURE_SHA256 === 'string' ? env.MCS_VERIFIER_CLOSURE_SHA256 : null,
          toolchain_sha256: typeof env.MCS_VERIFIER_TOOLCHAIN_SHA256 === 'string' ? env.MCS_VERIFIER_TOOLCHAIN_SHA256 : null,
        };
        const oidcRun = /^\d{1,15}$/.test(String(oidc.claims.run_id)) ? Number(oidc.claims.run_id) : null;
        const oidcAttempt = /^\d{1,15}$/.test(String(oidc.claims.run_attempt)) ? Number(oidc.claims.run_attempt) : null;
        data = await registerPublication(body, { repo, now, verifyRelease, verifierPins, oidcRun, oidcAttempt,
          publisherIdentity: oidc.publisherIdentity });
        // mcs.publication-record.v3はclosed object(additionalProperties:false)。
        // handlerのreplayed冪等情報はwire schema外のためheaderへ逃がす。
        replayedHeader = data.replayed === true ? 'true' : 'false';
        const { replayed: _replayed, ...record } = data;
        data = record;
      } else if (path === '/v3/mcs/publications/acceptances/register') {
        // 受入票の新規署名は固定collector workflowだけに許す。manual復旧などの
        // 別publisher workflowはreadできてもregisterできない。
        const collectorRef = typeof env.MCS_ACCEPTANCE_COLLECTOR_WORKFLOW_REF === 'string'
          ? env.MCS_ACCEPTANCE_COLLECTOR_WORKFLOW_REF : null;
        check(collectorRef !== null && collectorRef.length > 0, 503, 'PUBLISHER_CONFIG');
        check(oidc.claims.workflow_ref === collectorRef, 403, 'PUBLISHER_OIDC_DENIED');
        const gh = githubVerifierConfig(env);
        check(gh, 503, 'GITHUB_VERIFY_UNAVAILABLE');
        data = await registerPublisherAcceptance(body, { repo, now, env, publisherIdentity: oidc.publisherIdentity,
          verifyAcceptance: createGithubAcceptanceVerifier(gh, { fetcher }) });
      } else if (path === '/v3/mcs/publications/acceptances/read') {
        data = await readPublisherAcceptance(body, { repo });
      } else if (path === '/v3/mcs/publications/assets/read') {
        data = await readPublicationAsset(body, { repo, now, publisherIdentity: oidc.publisherIdentity });
      } else {
        let signing;
        try {
          signing = { kid: env.MCS_AUTO_SIGNING_KID, privateJwk: strictJSON(env.MCS_AUTO_PRIVATE_KEY), pins: strictJSON(env.MCS_AUTO_PINNED_KEYS) };
          check(typeof signing.kid === 'string' && signing.privateJwk && Array.isArray(signing.pins), 503, 'MCS_AUTO_SIGNING_UNAVAILABLE');
        } catch (e) { if (e instanceof HttpError) throw e; throw new HttpError(503, 'MCS_AUTO_SIGNING_UNAVAILABLE'); }
        // v3 streamのcode_seqはv1 release_bindingsと同一名前空間のため、
        // release-attestation.initial.jsonは同(stream,code_seq)の既存v1
        // attestationを正本として解決する。対象releaseが未登録ならnull→503。
        const resolveAttestation = async ({ pub }) => {
          const head = await repo.db.prepare(
            `SELECT c.trust_digest,v.not_before,v.expires_at,v.trust
             FROM release_trust_current c JOIN release_trust_versions v
             ON v.product=c.product AND v.trust_domain=c.trust_domain AND v.environment=c.environment
              AND v.stream_id=c.stream_id AND v.root_version=c.root_version
             WHERE c.product=? AND c.trust_domain=? AND c.environment=? AND c.stream_id=?`)
            .bind(pub.product, pub.trust_domain, pub.environment, pub.stream_id).first();
          if (!head) return null;
          let trust;
          try { trust = strictJSON(head.trust, 8); } catch { return null; }
          const skew = trust && trust.policy && Number.isSafeInteger(trust.policy.max_clock_skew_ms)
            && trust.policy.max_clock_skew_ms >= 0 ? trust.policy.max_clock_skew_ms : 0;
          if (!(now + 1000 <= head.expires_at && head.not_before <= now + skew)) return null;
          const row = await repo.db.prepare(
            `SELECT attestation FROM release_attestations
             WHERE product=? AND trust_domain=? AND environment=? AND stream_id=? AND code_seq=? AND trust_digest=?
              AND ?+1000<=expires_at AND ?+1000<=signer_expires_at AND not_before<=?+? AND signer_not_before<=?
             ORDER BY issued_at DESC, manifest_digest ASC LIMIT 1`)
            .bind(pub.product, pub.trust_domain, pub.environment, pub.stream_id, pub.code_seq, head.trust_digest,
              now, now, now, skew, now).first();
          return row ? row.attestation : null;
        };
        data = await finalizePublication(body, { repo, now, signing, publisherIdentity: oidc.publisherIdentity,
          resolveAcceptance: id => resolveStoredAcceptance(repo, id), resolveAttestation, releasePolicy: releasePolicy(env) });
      }
      return Response.json(data, { status: 200, headers: { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
        ...(replayedHeader === null ? {} : { 'x-mcs-replayed': replayedHeader }) } });
    } catch (error) {
      await reportPlatformFailure(observer, 'mcs-auto-publication', error, env, clock());
      return new Response(JSON.stringify({ code: error instanceof HttpError ? error.code : 'MCS_PUBLICATION_UNAVAILABLE' }),
        { status: error instanceof HttpError ? error.status : 503, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
    }
  } };
}
