import { CloudflareLists } from './cloudflare.js';
import { evaluateEvent, maintain } from './poller.js';
import { authenticateV1, exactFields, HttpError, jsonResponse, normalizeIP, readJSON } from './security.js';

export async function acceptEvent(request, env, now) {
  const { raw, body } = await readJSON(request);
  now ??= Date.now();
  const sourceHeader = request.headers.get('x-cfad-source');
  let keys;
  try { keys = JSON.parse(env.SOURCE_KEYS_JSON ?? '{}'); }
  catch { throw new HttpError(503, 'AUTH_UNAVAILABLE'); }
  const auth = await authenticateV1(request, raw, Object.hasOwn(keys, sourceHeader) ? keys[sourceHeader] : null, now);
  const eventFields = ['event_id', 'kind', 'ip', 'subject_hash', 'tenant_id', 'asset_id', 'environment', 'route_class'];
  if (!body || typeof body !== 'object' || Array.isArray(body) ||
      ['event_id', 'kind', 'ip', 'subject_hash'].some(key => !Object.hasOwn(body, key)) ||
      Object.keys(body).some(key => !eventFields.includes(key))) throw new HttpError(400, 'INVALID_FIELDS');
  if (typeof body.event_id !== 'string' || !/^[a-zA-Z0-9_-]{1,128}$/.test(body.event_id) ||
      !['auth_failure', 'auth_success'].includes(body.kind) ||
      typeof body.subject_hash !== 'string' || !/^[0-9a-f]{64}$/.test(body.subject_hash)) throw new HttpError(400, 'INVALID_EVENT');
  const ip = normalizeIP(body.ip);
  const scopeKeys = ['tenant_id', 'asset_id', 'environment', 'route_class'];
  const scoped = scopeKeys.every(key => body[key] !== undefined);
  if (!scoped && scopeKeys.some(key => body[key] !== undefined)) throw new HttpError(400, 'INVALID_EVENT');
  if (scoped) {
    for (const key of scopeKeys.slice(0, 3)) {
      if (typeof body[key] !== 'string' || !/^[A-Za-z0-9:_-]{1,100}$/.test(body[key])) throw new HttpError(400, 'INVALID_EVENT');
    }
    if (body.route_class !== 'browser') throw new HttpError(400, 'INVALID_EVENT');
  }
  const permission = await env.DB.prepare('SELECT allowed FROM source_permissions WHERE source=?').bind(auth.source).first();
  if (!permission?.allowed) throw new HttpError(403, 'SOURCE_DISABLED');
  const results = await env.DB.batch([
    env.DB.prepare('DELETE FROM ingest_nonces WHERE source=? AND expires_at<=?').bind(auth.source, now),
    env.DB.prepare(`INSERT OR IGNORE INTO ingest_nonces(source,nonce,request_hash,expires_at)
      SELECT ?,?,?,? WHERE EXISTS(SELECT 1 FROM source_permissions WHERE source=? AND allowed=1)`)
      .bind(auth.source, auth.nonce, auth.requestHash, now + 600000, auth.source),
    env.DB.prepare(`INSERT OR IGNORE INTO events(source,event_id,kind,ip,subject_hash,received_at,body_hash,tenant_id,asset_id,environment,route_class)
      SELECT ?,?,?,?,?,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM ingest_nonces WHERE source=? AND nonce=? AND request_hash=?)
      AND EXISTS(SELECT 1 FROM source_permissions WHERE source=? AND allowed=1)`)
      .bind(auth.source, body.event_id, body.kind, ip, body.subject_hash, now, auth.bodyHash,
        body.tenant_id ?? null, body.asset_id ?? null, body.environment ?? null, body.route_class ?? null,
        auth.source, auth.nonce, auth.requestHash, auth.source),
    env.DB.prepare(`INSERT OR IGNORE INTO telemetry_outbox(source,event_id)
      SELECT source,event_id FROM events WHERE source=? AND event_id=? AND body_hash=?
      AND EXISTS(SELECT 1 FROM ingest_nonces WHERE source=? AND nonce=? AND request_hash=?)
      AND EXISTS(SELECT 1 FROM source_permissions WHERE source=? AND allowed=1)`)
      .bind(auth.source, body.event_id, auth.bodyHash, auth.source, auth.nonce, auth.requestHash, auth.source),
    env.DB.prepare('SELECT body_hash FROM events WHERE source=? AND event_id=?').bind(auth.source, body.event_id),
    env.DB.prepare('SELECT request_hash FROM ingest_nonces WHERE source=? AND nonce=?').bind(auth.source, auth.nonce),
    env.DB.prepare('SELECT allowed FROM source_permissions WHERE source=?').bind(auth.source),
  ]);
  if (!results[6].results[0]?.allowed) throw new HttpError(403, 'SOURCE_DISABLED');
  if (results[5].results[0]?.request_hash !== auth.requestHash) throw new HttpError(401, 'NONCE_REUSED');
  if (results[4].results[0]?.body_hash !== auth.bodyHash) {
    await env.DB.prepare("INSERT INTO audit_events(action,resource_id,result,created_at) VALUES('EVENT_COLLISION',?,'REJECTED',?)")
      .bind(body.event_id, now).run();
    throw new HttpError(409, 'EVENT_COLLISION');
  }
  return results[2].meta.changes === 1 ? 'accepted' : 'duplicate';
}

export function createWorker(providerFactory = env => new CloudflareLists(env.CF_LIST_TOKEN)) {
  return {
    async fetch(request, env) {
      const requestId = crypto.randomUUID();
      try {
        const url = new URL(request.url);
        if (url.pathname === '/health' && request.method === 'GET' && !url.search) return jsonResponse(200, 'OK', requestId);
        if (url.protocol !== 'https:') throw new HttpError(400, 'HTTPS_REQUIRED');
        // 設定時のみ: routeの誤設定などで別hostに届いた要求を受けない(Fleet側boundaryと同じ多層防御)。
        if (env.R0_HOST !== undefined && url.host !== env.R0_HOST) throw new HttpError(403, 'ORIGIN_DENIED');
        if (url.pathname !== '/v1/events' || url.search) throw new HttpError(404, 'NOT_FOUND');
        if (request.method !== 'POST') throw new HttpError(405, 'METHOD_NOT_ALLOWED');
        const result = await acceptEvent(request, env);
        return jsonResponse(202, result, requestId);
      } catch (error) {
        return jsonResponse(error instanceof HttpError ? error.status : 503,
          error instanceof HttpError ? error.code : 'SERVICE_UNAVAILABLE', requestId);
      }
    },
    async scheduled(_event, env) { return maintain(env.DB, providerFactory(env), env); },
    async queue(batch, env) {
      for (const message of batch.messages) {
        try {
          exactFields(message.body, ['source', 'event_id']);
          if (typeof message.body.source !== 'string' || typeof message.body.event_id !== 'string') throw new HttpError(400, 'INVALID_QUEUE');
          await evaluateEvent(env.DB, message.body.source, message.body.event_id);
          // Mark the outbox row evaluated so a message that exhausted its
          // retries (DLQ) is distinguishable from one already processed.
          await env.DB.prepare("UPDATE telemetry_outbox SET state='evaluated' WHERE source=? AND event_id=?")
            .bind(message.body.source, message.body.event_id).run();
          message.ack();
        } catch (error) {
          // Deterministic rejection: retrying would never succeed.
          if (error instanceof HttpError) message.ack();
          else message.retry();
        }
      }
    },
  };
}

export default createWorker();
