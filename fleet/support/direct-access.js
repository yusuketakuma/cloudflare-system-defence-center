import { HttpError, exactFields } from '../../src/security.js';

const MAX_SESSION_MS = 30 * 60 * 1000;
const token = (value, name, max = 128) => {
  if (typeof value !== 'string' || value.length > max || !/^[A-Za-z0-9:_-]+$/.test(value)) throw new HttpError(400, 'INVALID_' + name);
  return value;
};
const uuid = value => typeof value === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value);
const text = (value, name, max = 500) => {
  if (typeof value !== 'string' || value.length < 1 || value.length > max) throw new HttpError(400, 'INVALID_' + name);
  return value;
};
const one = (db, sql, ...args) => db.prepare(sql).bind(...args).first();
const run = (db, sql, ...args) => db.prepare(sql).bind(...args).run();
const rows = async (db, sql, ...args) => (await db.prepare(sql).bind(...args).all()).results;
const changed = result => Number(result.meta?.changes ?? 0) === 1;

function validateCommon(body) {
  exactFields(body, ['session_id','case_id','device_id','kind','connection_method','operator_ref','ticket_id','purpose',
    'customer_consent_id','mfa_receipt_id','starts_at','expires_at','non_admin_account','patient_data_read','lan_routing',
    'allow_root','port_forwarding','agent_forwarding','file_transfer','recording_enabled','clipboard_enabled','screen_view_scope','screen_retention']);
  if (!uuid(body.session_id) || !uuid(body.case_id) || !uuid(body.device_id) || !uuid(body.customer_consent_id) || !uuid(body.mfa_receipt_id) ||
      !Number.isSafeInteger(body.starts_at) || !Number.isSafeInteger(body.expires_at) ||
      body.expires_at <= body.starts_at || body.expires_at > body.starts_at + MAX_SESSION_MS) throw new HttpError(400, 'INVALID_DIRECT_SESSION');
  token(body.operator_ref, 'OPERATOR'); token(body.ticket_id, 'TICKET'); text(body.purpose, 'PURPOSE');
  if (!['ssh','screen'].includes(body.kind)) throw new HttpError(400, 'INVALID_DIRECT_KIND');
  if (body.non_admin_account !== true || body.patient_data_read !== false || body.lan_routing !== false ||
      body.allow_root !== false || body.port_forwarding !== 'disabled' || body.agent_forwarding !== false ||
      body.file_transfer !== false || body.recording_enabled !== false || body.clipboard_enabled !== false) throw new HttpError(400, 'DIRECT_PRIVILEGE_DENIED');
  if (body.kind === 'ssh' && !['cloudflared_tunnel','access_infrastructure_ssh'].includes(body.connection_method)) throw new HttpError(400, 'INVALID_CONNECTION_METHOD');
  if (body.kind === 'screen') {
    if (body.connection_method !== 'vnc_tunnel') throw new HttpError(400, 'INVALID_CONNECTION_METHOD');
    text(body.screen_view_scope, 'SCREEN_SCOPE'); text(body.screen_retention, 'SCREEN_RETENTION');
  } else if (body.screen_view_scope !== null || body.screen_retention !== null) throw new HttpError(400, 'INVALID_DIRECT_SESSION');
}

export async function requestDirectSession(db, tenant, body, now = Date.now()) {
  validateCommon(body);
  if (body.starts_at > now + MAX_SESSION_MS || body.expires_at <= now) throw new HttpError(400, 'INVALID_DIRECT_WINDOW');
  const supportCase = await one(db, `SELECT state,expires_at FROM support_cases WHERE tenant_id=? AND case_id=? AND device_id=?
    AND state='open' AND expires_at>?`, tenant, body.case_id, body.device_id, now);
  if (!supportCase) throw new HttpError(403, 'DIRECT_CASE_DENIED');
  if (body.expires_at > supportCase.expires_at) throw new HttpError(409, 'DIRECT_CASE_WINDOW_DENIED');
  const result = await run(db, `INSERT OR IGNORE INTO support_direct_sessions
    (tenant_id,session_id,case_id,device_id,kind,connection_method,operator_ref,ticket_id,purpose,customer_consent_id,mfa_receipt_id,
     state,starts_at,expires_at,non_admin_account,patient_data_read,lan_routing,allow_root,port_forwarding,agent_forwarding,file_transfer,
     recording_enabled,clipboard_enabled,screen_view_scope,screen_retention,created_at,updated_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,'requested',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    tenant, body.session_id, body.case_id, body.device_id, body.kind, body.connection_method, body.operator_ref, body.ticket_id, body.purpose,
    body.customer_consent_id, body.mfa_receipt_id, body.starts_at, body.expires_at, 1, 0, 0, 0, 'disabled', 0, 0, 0, 0,
    body.screen_view_scope, body.screen_retention, now, now);
  if (!changed(result)) throw new HttpError(409, 'DIRECT_SESSION_EXISTS');
  await run(db, `INSERT INTO support_direct_events(tenant_id,event_id,session_id,action,result,created_at)
    VALUES (?,?,?,'request','accepted',?)`, tenant, crypto.randomUUID(), body.session_id, now);
  return { status: 'requested', session_id: body.session_id, expires_at: body.expires_at };
}

export async function activateDirectSession(db, tenant, sessionId, now = Date.now()) {
  const result = await run(db, `UPDATE support_direct_sessions SET state='active',updated_at=? WHERE tenant_id=? AND session_id=?
    AND state='requested' AND starts_at<=? AND expires_at>?`, now, tenant, sessionId, now, now);
  return changed(result);
}

export async function extendDirectSession(db, tenant, body, now = Date.now()) {
  exactFields(body, ['extension_id','session_id','approval_id','mfa_receipt_id','new_expires_at']);
  if (!uuid(body.extension_id) || !uuid(body.session_id) || !uuid(body.approval_id) || !uuid(body.mfa_receipt_id) ||
      !Number.isSafeInteger(body.new_expires_at) || body.new_expires_at <= now) throw new HttpError(400, 'INVALID_DIRECT_EXTENSION');
  const session = await one(db, `SELECT s.state,s.expires_at,c.expires_at AS case_expires_at FROM support_direct_sessions s
    JOIN support_cases c ON c.tenant_id=s.tenant_id AND c.case_id=s.case_id
    WHERE s.tenant_id=? AND s.session_id=?`, tenant, body.session_id);
  if (!session || !['requested','active'].includes(session.state) || session.expires_at <= now ||
      body.new_expires_at <= session.expires_at || body.new_expires_at > session.expires_at + MAX_SESSION_MS ||
      body.new_expires_at > session.case_expires_at) throw new HttpError(409, 'DIRECT_EXTENSION_DENIED');
  const results = await db.batch([
    db.prepare(`INSERT INTO support_direct_extensions(tenant_id,extension_id,session_id,approval_id,mfa_receipt_id,previous_expires_at,new_expires_at,created_at)
      VALUES (?,?,?,?,?,?,?,?)`).bind(tenant, body.extension_id, body.session_id, body.approval_id, body.mfa_receipt_id, session.expires_at, body.new_expires_at, now),
    db.prepare(`UPDATE support_direct_sessions SET expires_at=?,extension_count=extension_count+1,updated_at=?
      WHERE tenant_id=? AND session_id=? AND state IN ('requested','active') AND expires_at=?`)
      .bind(body.new_expires_at, now, tenant, body.session_id, session.expires_at),
    db.prepare(`INSERT INTO support_direct_events(tenant_id,event_id,session_id,action,result,created_at)
      VALUES (?,?,?,'extend','accepted',?)`).bind(tenant, crypto.randomUUID(), body.session_id, now),
  ]);
  if (!changed(results[1])) throw new HttpError(409, 'DIRECT_EXTENSION_DENIED');
  return true;
}

export async function completeDirectSession(db, tenant, sessionId, proof, now = Date.now()) {
  exactFields(proof, ['sessions_terminated','child_processes_terminated','authorized_keys_removed','tunnel_token_revoked','existing_services_untouched','residuals']);
  if (!Array.isArray(proof.sessions_terminated) || proof.sessions_terminated.length > 20 ||
      !Number.isSafeInteger(proof.child_processes_terminated) || proof.child_processes_terminated < 0 ||
      proof.authorized_keys_removed !== true || proof.tunnel_token_revoked !== true || proof.existing_services_untouched !== true ||
      !Array.isArray(proof.residuals) || proof.residuals.length !== 0) throw new HttpError(409, 'DIRECT_TEARDOWN_INCOMPLETE');
  const encoded = JSON.stringify(proof);
  const result = await run(db, `UPDATE support_direct_sessions SET state='ended',end_proof=?,ended_at=?,updated_at=?
    WHERE tenant_id=? AND session_id=? AND state IN ('requested','active','ending')`, encoded, now, now, tenant, sessionId);
  if (!changed(result)) return false;
  await run(db, `INSERT INTO support_direct_events(tenant_id,event_id,session_id,action,result,created_at)
    VALUES (?,?,?,'teardown','verified',?)`, tenant, crypto.randomUUID(), sessionId, now);
  return true;
}

export async function maintainDirectSessions(db, tenant, now = Date.now()) {
  const expired = await rows(db, `SELECT session_id,state,expires_at FROM support_direct_sessions WHERE tenant_id=?
    AND state IN ('requested','active') AND expires_at<=? LIMIT 100`, tenant, now);
  const actions = [];
  for (const session of expired) {
    const next = session.state === 'active' ? 'ending' : 'expired';
    const results = await db.batch([
      db.prepare(`UPDATE support_direct_sessions SET state=?,updated_at=? WHERE tenant_id=? AND session_id=? AND state=? AND expires_at=?`)
        .bind(next, now, tenant, session.session_id, session.state, session.expires_at),
      db.prepare(`INSERT INTO support_direct_events(tenant_id,event_id,session_id,action,result,created_at)
        VALUES (?,?,?,'watchdog',?,?)`).bind(tenant, crypto.randomUUID(), session.session_id, next, now),
    ]);
    if (changed(results[0])) actions.push({ session_id: session.session_id, action: next === 'ending' ? 'terminate_required' : 'expired_unstarted' });
  }
  return actions;
}
