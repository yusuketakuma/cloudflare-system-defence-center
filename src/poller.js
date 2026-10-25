import { dispatchPlanned, planLease, releaseSweep } from './edge.js';

export async function evaluateEvent(db, source, eventId, now = Date.now()) {
  const event = await db.prepare('SELECT * FROM events WHERE source=? AND event_id=?').bind(source, eventId).first();
  if (!event || event.kind !== 'auth_failure' || event.received_at < now - 300000) return null;
  const counts = await db.prepare(`SELECT COUNT(*) AS failures,COUNT(DISTINCT subject_hash) AS subjects
    FROM events WHERE source=? AND ip=? AND kind='auth_failure' AND received_at>=? AND received_at<=?`)
    .bind(source, event.ip, now - 300000, now).first();
  if (counts.failures < 100 || counts.subjects < 20) return null;
  return planLease(db, { source, ip: event.ip, expiresAt: now + 600000, actionExpiresAt: now + 60000 }, now);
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
  try { await dispatchPlanned(db, provider, env, clock); }
  catch { codes.push('DISPATCH_SWEEP_FAILED'); }
  return codes;
}
