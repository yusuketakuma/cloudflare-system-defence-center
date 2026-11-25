import { dispatchPlanned, planLease, releaseSweep } from './edge.js';

export async function evaluateEvent(db, source, eventId, now = Date.now()) {
  const event = await db.prepare('SELECT * FROM events WHERE source=? AND event_id=?').bind(source, eventId).first();
  // The detection window is anchored at the event's reception time, not the
  // (up to one cron period later) evaluation time, and stale events are given
  // a full lease length of queue slack before being skipped.
  if (!event || event.kind !== 'auth_failure' || event.received_at < now - 600000) return null;
  const counts = event.asset_id
    ? await db.prepare(`SELECT COUNT(*) AS failures,COUNT(DISTINCT subject_hash) AS subjects
      FROM events WHERE source=? AND ip=? AND kind='auth_failure' AND received_at>=? AND received_at<=?
      AND tenant_id=? AND asset_id=? AND environment=? AND route_class=?`)
      .bind(source, event.ip, event.received_at - 300000, event.received_at, event.tenant_id, event.asset_id, event.environment, event.route_class).first()
    : await db.prepare(`SELECT COUNT(*) AS failures,COUNT(DISTINCT subject_hash) AS subjects
      FROM events WHERE source=? AND ip=? AND kind='auth_failure' AND received_at>=? AND received_at<=? AND asset_id IS NULL`)
      .bind(source, event.ip, event.received_at - 300000, event.received_at).first();
  if (counts.failures < 100 || counts.subjects < 20) return null;
  // action_expires_at must exceed the cron period or a queued lease can never be dispatched.
  const scope = event.asset_id ? {
    tenantId: event.tenant_id, assetId: event.asset_id, environment: event.environment, routeClass: event.route_class,
  } : {};
  return planLease(db, { source, ip: event.ip, expiresAt: now + 600000, actionExpiresAt: now + 600000, ...scope }, now);
}

export async function requeuePending(db, queue) {
  if (!queue) return;
  const rows = (await db.prepare("SELECT source,event_id FROM telemetry_outbox WHERE state='pending' LIMIT 100").all()).results;
  for (const row of rows) {
    await queue.send(row);
    await db.prepare("UPDATE telemetry_outbox SET state='sent' WHERE source=? AND event_id=?")
      .bind(row.source, row.event_id).run();
  }
}

export async function maintain(db, provider, env, clock = Date.now) {
  const codes = [];
  // Cleanup must run even when telemetry, analysis or notification fails.
  try { codes.push(...await releaseSweep(db, provider, clock)); }
  catch { codes.push('RELEASE_SWEEP_FAILED'); }
  try { await requeuePending(db, env.TELEMETRY_QUEUE); }
  catch { codes.push('TELEMETRY_REQUEUE_FAILED'); }
  try { codes.push(...await dispatchPlanned(db, provider, env, clock)); }
  catch { codes.push('DISPATCH_SWEEP_FAILED'); }
  // Expired nonces of dormant sources are swept globally; the per-source
  // delete at ingest only covers sources that keep sending.
  try { await db.prepare('DELETE FROM ingest_nonces WHERE expires_at<=?').bind(clock()).run(); }
  catch { codes.push('NONCE_SWEEP_FAILED'); }
  // 受付済みイベントの容量上限: 検知窓(10分)を大きく超える24h保持で無制限蓄積を止める。
  // outbox行はeventsのFK依存のため先に消す。
  try {
    await db.prepare('DELETE FROM telemetry_outbox WHERE EXISTS(SELECT 1 FROM events e WHERE e.source=telemetry_outbox.source AND e.event_id=telemetry_outbox.event_id AND e.received_at<=?)').bind(clock()-86400000).run();
    await db.prepare('DELETE FROM events WHERE received_at<=?').bind(clock()-86400000).run();
    // 終端lease(参照されるreceipt含む)はaction期限から24時間で、監査は90日で保持期限切れ。
    await db.prepare("DELETE FROM mutation_receipts WHERE EXISTS(SELECT 1 FROM leases l WHERE l.lease_id=mutation_receipts.lease_id AND l.state IN ('expired','failed','not_sent','canceled','confirmed_absent','manual_conflict','confirmed_present') AND l.action_expires_at<=?)").bind(clock()-86400000).run();
    await db.prepare("DELETE FROM leases WHERE state IN ('expired','failed','not_sent','canceled','confirmed_absent','manual_conflict','confirmed_present') AND action_expires_at<=?").bind(clock()-86400000).run();
    await db.prepare('DELETE FROM audit_events WHERE created_at<=?').bind(clock()-90*86400000).run();
  }
  catch { codes.push('EVENT_RETENTION_FAILED'); }
  if (codes.length) {
    // scheduled return values are not persisted by Workers; keep the codes.
    try {
      await db.batch(codes.map(code => db.prepare(
        "INSERT INTO audit_events(action,resource_id,result,created_at) VALUES('MAINTENANCE_FAILED',?,'FAILED',?)").bind(code, clock())));
    } catch { /* still return the codes to the caller */ }
  }
  return codes;
}
