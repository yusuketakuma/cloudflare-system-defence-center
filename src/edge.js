import { digest, normalizeIP } from './security.js';

export const TERMINAL = ['canceled', 'expired', 'confirmed_absent', 'manual_conflict'];
const statement = (db, sql, ...args) => db.prepare(sql).bind(...args);
const all = async stmt => (await stmt.all()).results;
const changed = result => Number(result.meta?.changes ?? 0);

export async function stopPolicy(db, now = Date.now()) {
  await db.batch([
    db.prepare("UPDATE safety_policy SET mode='observe', epoch=epoch+1 WHERE singleton=1"),
    statement(db, `UPDATE leases SET state=CASE WHEN state='planned' THEN 'canceled' ELSE 'revoke_requested' END,
      remove_requested=1,updated_at=? WHERE state NOT IN ('canceled','expired','confirmed_absent','manual_conflict')`, now),
    // epoch was already incremented above; record the generation that was stopped.
    statement(db, `INSERT INTO audit_events(action,resource_id,policy_epoch,result,created_at)
      SELECT 'POLICY_STOP','policy',epoch-1,'ACCEPTED',? FROM safety_policy WHERE singleton=1`, now),
  ]);
}

export async function revokeSource(db, source, now = Date.now()) {
  await db.batch([
    statement(db, 'UPDATE source_permissions SET allowed=0 WHERE source=?', source),
    statement(db, `UPDATE leases SET state=CASE WHEN state='planned' THEN 'canceled' ELSE 'revoke_requested' END,
      remove_requested=1,updated_at=? WHERE source=? AND state NOT IN ('canceled','expired','confirmed_absent','manual_conflict')`, now, source),
    statement(db, `INSERT INTO audit_events(action,resource_id,result,created_at) VALUES('SOURCE_REVOKED',?,'ACCEPTED',?)`, source, now),
  ]);
}

export async function planLease(db, input, now = Date.now()) {
  const ip = normalizeIP(input.ip);
  const leaseId = crypto.randomUUID();
  if (!Number.isSafeInteger(input.expiresAt) || !Number.isSafeInteger(input.actionExpiresAt) ||
      input.expiresAt <= now || input.actionExpiresAt <= now) return null;
  const result = await statement(db, `INSERT OR IGNORE INTO leases
    (ip,lease_id,source,account_id,list_id,policy_epoch,state,expires_at,action_expires_at,updated_at)
    SELECT ?,?,s.source,s.account_id,s.list_id,p.epoch,'planned',?,?,?
    FROM source_permissions s CROSS JOIN safety_policy p
    WHERE s.source=? AND s.allowed=1 AND p.singleton=1 AND p.mode='enforce'
    AND (SELECT COUNT(*) FROM leases l WHERE l.account_id=s.account_id
      AND l.state NOT IN ('canceled','expired','confirmed_absent')) < p.max_active`,
  ip, leaseId, input.expiresAt, input.actionExpiresAt, now, input.source).run();
  if (changed(result)) return leaseId;
  // The ip-keyed row stays after a terminal state (stops are never deleted);
  // replanning reuses that row so a re-attacking ip is not permanently locked out.
  const perm = await statement(db, `SELECT s.account_id,s.list_id,p.epoch AS epoch,p.max_active
    FROM source_permissions s CROSS JOIN safety_policy p
    WHERE s.source=? AND s.allowed=1 AND p.singleton=1 AND p.mode='enforce'`, input.source).first();
  if (!perm) return null;
  // lease_idはreceiptとauditが指すため終端行でも変更しない(外部キー違反を避ける)。
  // remove_requestedはstopPolicy/revokeSourceで立ったまま残るので、再計画で戻す。
  const terminal = await statement(db, `SELECT lease_id FROM leases WHERE ip=?
    AND state IN ('canceled','expired','confirmed_absent','manual_conflict')`, ip).first();
  if (!terminal) return null;
  const replan = await statement(db, `UPDATE leases SET source=?,account_id=?,list_id=?,policy_epoch=?,
    state='planned',expires_at=?,action_expires_at=?,owner_comment=NULL,claim_token=NULL,
    owned_observed=0,add_terminal=0,remove_requested=0,last_code=NULL,updated_at=?
    WHERE lease_id=? AND state IN ('canceled','expired','confirmed_absent','manual_conflict')
    AND (SELECT COUNT(*) FROM leases l WHERE l.account_id=?
      AND l.state NOT IN ('canceled','expired','confirmed_absent')) < ?`,
  input.source, perm.account_id, perm.list_id, perm.epoch,
  input.expiresAt, input.actionExpiresAt, now, terminal.lease_id, perm.account_id, perm.max_active).run();
  return changed(replan) ? terminal.lease_id : null;
}

async function setCode(db, leaseId, code, now) {
  await statement(db, `UPDATE leases SET last_code=?,updated_at=? WHERE lease_id=?
    AND state NOT IN ('canceled','expired','confirmed_absent','manual_conflict')`, code, now, leaseId).run();
}

export async function authorizeAndClaim(db, lease, comment, env, now) {
  if (env.MODE !== 'enforce' || env.WRITES_ACCEPTED !== 'true') return null;
  const token = crypto.randomUUID();
  const mutationId = crypto.randomUUID();
  const dayStart = Math.floor(now / 86400000) * 86400000;
  const results = await db.batch([
    statement(db, `UPDATE leases SET state='dispatching',claim_token=?,owner_comment=?,updated_at=?
      WHERE lease_id=? AND state='planned' AND remove_requested=0 AND expires_at>? AND action_expires_at>?
      AND source=? AND account_id=? AND list_id=? AND policy_epoch=?
      AND EXISTS(SELECT 1 FROM safety_policy p JOIN source_permissions s ON s.source=leases.source
        WHERE p.singleton=1 AND p.mode='enforce' AND p.epoch=leases.policy_epoch AND s.allowed=1
        AND s.account_id=leases.account_id AND s.list_id=leases.list_id
        AND (SELECT COUNT(*) FROM leases l WHERE l.account_id=leases.account_id
          AND l.state NOT IN ('canceled','expired','confirmed_absent')) <= p.max_active
        AND (SELECT COUNT(*) FROM mutation_receipts r JOIN leases l ON l.lease_id=r.lease_id
          WHERE l.account_id=leases.account_id AND r.kind='ADD' AND r.created_at>=?
          AND r.state!='not_sent') < p.max_daily)
      AND NOT EXISTS(SELECT 1 FROM mutation_receipts r JOIN leases l ON l.lease_id=r.lease_id
        WHERE l.account_id=leases.account_id AND r.state IN ('dispatching','submitted','outcome_unknown'))`,
    token, comment, now, lease.lease_id, now, now, lease.source, lease.account_id, lease.list_id, lease.policy_epoch, dayStart),
    statement(db, `INSERT INTO mutation_receipts(mutation_id,lease_id,kind,state,created_at,updated_at)
      SELECT ?,lease_id,'ADD','dispatching',?,? FROM leases WHERE lease_id=? AND claim_token=? AND state='dispatching'`,
    mutationId, now, now, lease.lease_id, token),
    statement(db, `INSERT INTO audit_events(action,resource_id,policy_epoch,result,created_at)
      SELECT 'ADD_ADMITTED',lease_id,policy_epoch,'DISPATCHING',? FROM leases
      WHERE lease_id=? AND claim_token=? AND state='dispatching'`, now, lease.lease_id, token),
  ]);
  return changed(results[0]) === 1 ? mutationId : null;
}

async function recordResult(db, leaseId, mutationId, kind, operationId, now) {
  await db.batch([
    statement(db, `UPDATE mutation_receipts SET state='submitted',provider_operation_id=?,updated_at=?
      WHERE mutation_id=? AND state='dispatching'`, operationId, now, mutationId),
    statement(db, `UPDATE leases SET state=CASE WHEN remove_requested=1 THEN 'revoke_requested' ELSE ? END,
      updated_at=? WHERE lease_id=? AND state NOT IN ('canceled','expired','confirmed_absent','manual_conflict')`,
    kind === 'ADD' ? 'submitted' : 'remove_submitted', now, leaseId),
  ]);
}

async function unknownResult(db, leaseId, mutationId, now) {
  await db.batch([
    statement(db, `UPDATE mutation_receipts SET state='outcome_unknown',updated_at=?
      WHERE mutation_id=? AND state='dispatching'`, now, mutationId),
    statement(db, `UPDATE leases SET state=CASE WHEN remove_requested=1 THEN 'revoke_requested' ELSE 'outcome_unknown' END,
      last_code='OUTCOME_UNKNOWN',updated_at=? WHERE lease_id=?
      AND state NOT IN ('canceled','expired','confirmed_absent','manual_conflict')`, now, leaseId),
  ]);
}

export async function dispatchLease(db, leaseId, provider, env, clock = Date.now) {
  const lease = await statement(db, 'SELECT * FROM leases WHERE lease_id=?', leaseId).first();
  if (!lease || lease.state !== 'planned') return 'NOT_PLANNED';
  if (!provider.capabilities?.exclusiveWriter) return 'UNVERIFIED_WRITER_SCOPE';
  // All preflight awaits precede the durable authorization decision.
  const found = await provider.find(lease.account_id, lease.list_id, lease.ip);
  const comment = 'sdc:' + await digest(lease.lease_id);
  if (!found.complete || !found.authoritative) { await setCode(db, leaseId, 'INCOMPLETE_LISTING', clock()); return 'INCOMPLETE_LISTING'; }
  if (found.items.length) {
    await markConflict(db, leaseId, clock(), 'PREEXISTING_ITEM');
    return 'MANUAL_CONFLICT';
  }
  const mutationId = await authorizeAndClaim(db, lease, comment, env, clock());
  if (!mutationId) return 'DENIED';
  if (clock() >= Math.min(lease.expires_at, lease.action_expires_at)) {
    await db.batch([
      statement(db, "UPDATE mutation_receipts SET state='not_sent',updated_at=? WHERE mutation_id=?", clock(), mutationId),
      statement(db, `UPDATE leases SET state='expired',last_code='EXPIRED_BEFORE_SEND',updated_at=? WHERE lease_id=?
        AND state IN ('dispatching','revoke_requested')`, clock(), leaseId),
    ]);
    return 'EXPIRED';
  }
  try {
    const operationId = await provider.add(lease.account_id, lease.list_id, lease.ip, comment);
    if (typeof operationId !== 'string' || !/^[a-zA-Z0-9_-]{1,128}$/.test(operationId)) throw new Error('MISSING_RECEIPT');
    await recordResult(db, leaseId, mutationId, 'ADD', operationId, clock());
    return 'SUBMITTED';
  } catch {
    // A failed receipt write is also ambiguous; never reset to planned.
    await unknownResult(db, leaseId, mutationId, clock());
    return 'OUTCOME_UNKNOWN';
  }
}

async function pollReceipts(db, lease, provider, now) {
  const receipts = await all(statement(db, `SELECT * FROM mutation_receipts WHERE lease_id=?
    AND state IN ('dispatching','submitted','outcome_unknown')`, lease.lease_id));
  for (const receipt of receipts) {
    if (!receipt.provider_operation_id) continue;
    const status = await provider.operation(lease.account_id, receipt.provider_operation_id);
    if (!['completed', 'failed'].includes(status)) continue;
    await db.batch([
      statement(db, 'UPDATE mutation_receipts SET state=?,updated_at=? WHERE mutation_id=?', status, now, receipt.mutation_id),
      ...(receipt.kind === 'ADD' ? [statement(db, 'UPDATE leases SET add_terminal=1,updated_at=? WHERE lease_id=?', now, lease.lease_id)] : []),
    ]);
  }
}

async function markConflict(db, leaseId, now, code = 'OWNERSHIP_CONFLICT') {
  await db.batch([
    statement(db, `UPDATE leases SET state='manual_conflict',last_code=?,updated_at=? WHERE lease_id=?
      AND state NOT IN ('canceled','expired','confirmed_absent','manual_conflict')`, code, now, leaseId),
    statement(db, `INSERT INTO audit_events(action,resource_id,result,created_at)
      SELECT ?,?,'MANUAL',? WHERE changes()=1`, code, leaseId, now),
  ]);
}

export async function reconcileLease(db, leaseId, provider, clock = Date.now) {
  let lease = await statement(db, 'SELECT * FROM leases WHERE lease_id=?', leaseId).first();
  if (!lease || TERMINAL.includes(lease.state) || lease.state === 'planned') return;
  await pollReceipts(db, lease, provider, clock());
  lease = await statement(db, 'SELECT * FROM leases WHERE lease_id=?', leaseId).first();
  if (!lease || TERMINAL.includes(lease.state)) return;
  const permission = await statement(db, `SELECT p.mode,p.epoch,s.allowed,s.account_id,s.list_id
    FROM safety_policy p LEFT JOIN source_permissions s ON s.source=? WHERE p.singleton=1`, lease.source).first();
  const revoke = lease.expires_at <= clock() || lease.action_expires_at <= clock() || lease.remove_requested === 1 ||
    !permission || permission.mode !== 'enforce' || permission.epoch !== lease.policy_epoch || !permission.allowed ||
    permission.account_id !== lease.account_id || permission.list_id !== lease.list_id;
  if (revoke) {
    const result = await statement(db, `UPDATE leases SET state='revoke_requested',remove_requested=1,updated_at=?
      WHERE lease_id=? AND state NOT IN ('canceled','expired','confirmed_absent','manual_conflict')`, clock(), leaseId).run();
    if (changed(result) !== 1) return;
  }
  const found = await provider.find(lease.account_id, lease.list_id, lease.ip);
  if (!found.complete) { await setCode(db, leaseId, 'INCOMPLETE_LISTING', clock()); return; }
  if (!found.items.length) {
    if (lease.add_terminal && found.authoritative) {
      const proof = JSON.stringify({ account: lease.account_id, list: lease.list_id, lease: leaseId,
        ip: lease.ip, add_terminal: true, observed_after_barrier: clock(), complete: true });
      await statement(db, `UPDATE leases SET state='confirmed_absent',last_code=NULL,absence_proof=?,updated_at=?
        WHERE lease_id=? AND state NOT IN ('canceled','expired','confirmed_absent','manual_conflict')`, proof, clock(), leaseId).run();
    } else {
      await setCode(db, leaseId, lease.add_terminal ? 'ABSENCE_UNVERIFIED' : 'ADD_UNRESOLVED', clock());
    }
    return;
  }
  if (found.items.length !== 1 || found.items[0].comment !== lease.owner_comment ||
      normalizeIP(found.items[0].ip) !== lease.ip) { await markConflict(db, leaseId, clock()); return; }
  const observed = await statement(db, `UPDATE leases SET owned_observed=1,updated_at=? WHERE lease_id=?
    AND state NOT IN ('canceled','expired','confirmed_absent','manual_conflict')`, clock(), leaseId).run();
  if (changed(observed) !== 1) return;
  if (!revoke) {
    await statement(db, `UPDATE leases SET state='confirmed_present' WHERE lease_id=? AND remove_requested=0
      AND state NOT IN ('revoke_requested','canceled','expired','confirmed_absent','manual_conflict')`, leaseId).run();
    return;
  }
  if (!provider.capabilities?.exclusiveWriter || !provider.capabilities?.stableItemIds) {
    await setCode(db, leaseId, 'MANUAL_CLEANUP_REQUIRED', clock()); return;
  }
  const mutationId = crypto.randomUUID();
  const token = crypto.randomUUID();
  const now = clock();
  const results = await db.batch([
    statement(db, `UPDATE leases SET claim_token=?,updated_at=? WHERE lease_id=? AND state='revoke_requested'
      AND NOT EXISTS(SELECT 1 FROM mutation_receipts WHERE lease_id=? AND kind='DELETE' AND item_id=?
        AND state IN ('submitted','dispatching','outcome_unknown'))`,
    token, now, leaseId, leaseId, found.items[0].id),
    statement(db, `INSERT INTO mutation_receipts(mutation_id,lease_id,kind,state,item_id,created_at,updated_at)
      SELECT ?,lease_id,'DELETE','dispatching',?,?,? FROM leases WHERE lease_id=? AND claim_token=?`,
    mutationId, found.items[0].id, now, now, leaseId, token),
    statement(db, `INSERT INTO audit_events(action,resource_id,policy_epoch,result,created_at)
      SELECT 'DELETE_ADMITTED',lease_id,policy_epoch,'DISPATCHING',? FROM leases WHERE lease_id=? AND claim_token=?`, now, leaseId, token),
  ]);
  if (changed(results[0]) !== 1) return;
  const latest = await provider.find(lease.account_id, lease.list_id, lease.ip);
  if (!latest.complete || latest.items.length !== 1 || latest.items[0].id !== found.items[0].id ||
      latest.items[0].comment !== lease.owner_comment || normalizeIP(latest.items[0].ip) !== lease.ip) {
    await statement(db, "UPDATE mutation_receipts SET state='not_sent',updated_at=? WHERE mutation_id=?", clock(), mutationId).run();
    if (latest.complete && latest.items.length) await markConflict(db, leaseId, clock());
    else await setCode(db, leaseId, latest.complete ? 'REMOVAL_RECHECK_ABSENT' : 'INCOMPLETE_LISTING', clock());
    return;
  }
  try {
    const operationId = await provider.remove(lease.account_id, lease.list_id, found.items[0].id);
    if (typeof operationId !== 'string' || !/^[a-zA-Z0-9_-]{1,128}$/.test(operationId)) throw new Error('MISSING_RECEIPT');
    await recordResult(db, leaseId, mutationId, 'DELETE', operationId, clock());
  } catch { await unknownResult(db, leaseId, mutationId, clock()); }
}

export async function releaseSweep(db, provider, clock = Date.now) {
  const leases = await all(db.prepare(`SELECT * FROM leases
    WHERE state NOT IN ('canceled','expired','confirmed_absent','manual_conflict')
    ORDER BY expires_at LIMIT 100`));
  const errors = [];
  for (const lease of leases) {
    try {
      if (lease.state === 'planned') {
        if (Math.min(lease.expires_at, lease.action_expires_at) <= clock())
          await statement(db, "UPDATE leases SET state='expired',updated_at=? WHERE lease_id=? AND state='planned'", clock(), lease.lease_id).run();
      } else await reconcileLease(db, lease.lease_id, provider, clock);
    } catch { errors.push('RELEASE_RECONCILIATION_FAILED'); }
  }
  return errors;
}

export async function dispatchPlanned(db, provider, env, clock = Date.now) {
  const leases = await all(db.prepare("SELECT lease_id FROM leases WHERE state='planned' ORDER BY expires_at LIMIT 100"));
  const errors = [];
  // Per-lease isolation like releaseSweep: one bad lease must not block the rest.
  for (const { lease_id } of leases) {
    try { await dispatchLease(db, lease_id, provider, env, clock); }
    catch { errors.push('DISPATCH_LEASE_FAILED'); }
  }
  return errors;
}
