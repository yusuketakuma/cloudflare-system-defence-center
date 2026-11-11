import { FleetRepository } from '../../repository.js';

// v3 auto永続化。commit/dedupe(request_commits)/quota/auditは既存FleetRepository機構をそのまま使う。
// durable dedupeは request_commits(24h)を越えて mcs_auto_start_requests/mcs_auto_operations のPKで行う。
export class AutoRepository extends FleetRepository {}

// TX01: request_commitsのcommit IDは試行ごとに新規発行する。業務request_idの
// durable dedupe/replayは専用table(receipts/previews/actions/operations)側で行い、
// 過去commit行を$COMMITの根拠にしない。
export const autoAttemptId = () => crypto.randomUUID();

// 旧familyの未解決device operation。support/restartはstate集合、release_apply/support_configは
// 正本のslot_held=1(各unique indexと同じ未解決定義)に未解決stateを併記する。
// autoはslot_held=1または未解決phase。integrity holdはdevice単位で常に未解決扱い。
// 新しいdevice変更familyを追加したらここへ足し、旧family側guardにもmcs_auto_operationsを含める(C6)。
export const AUTO_UNRESOLVED_PHASES = ['signing_reserved', 'grant_issued', 'started', 'reported', 'unknown'];
const UNRESOLVED_FAMILIES = [
  ['support_operations', "state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown')"],
  ['release_apply_operations', "slot_held=1 OR state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown')"],
  ['support_restart_operations', "state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown')"],
  ['support_config_operations', "slot_held=1 OR state IN ('proposed','approved','queued','locally_admitted','grant_consumed','applying','applied','unknown','restore_pending','restore_unknown','restore_conflict')"],
];
const INTEGRITY_HOLDS = ['support_config_integrity_holds', 'release_apply_integrity_holds'];

// auto START予約用: 全旧familyとauto自身の未解決operation/holdが無いことを同一commit guardで要求する。
// 戻り値はcommit()のguard引数へそのまま渡せる {sql,args}。tenant/deviceは呼出側で束縛する。
export function deviceConflictGuard(tenant, device) {
  const sql = [];
  const args = [];
  for (const [table, where] of UNRESOLVED_FAMILIES) {
    sql.push(`NOT EXISTS(SELECT 1 FROM ${table} WHERE tenant_id=? AND device_id=? AND (${where}))`);
    args.push(tenant, device);
  }
  for (const table of INTEGRITY_HOLDS) {
    sql.push(`NOT EXISTS(SELECT 1 FROM ${table} WHERE tenant_id=? AND device_id=?)`);
    args.push(tenant, device);
  }
  sql.push(`NOT EXISTS(SELECT 1 FROM mcs_auto_operations WHERE tenant_id=? AND device_id=? AND (slot_held=1 OR phase IN (${AUTO_UNRESOLVED_PHASES.map(p => `'${p}'`).join(',')})))`);
  args.push(tenant, device);
  return { sql: sql.join(' AND '), args };
}

// tenant+environmentのauto slotが空いていること。取得はslotInsert側の原子guardで行う。
export function slotFreeGuard(tenant, environment) {
  return { sql: 'NOT EXISTS(SELECT 1 FROM mcs_auto_tenant_slots WHERE tenant_id=? AND environment=?)', args: [tenant, environment] };
}

// $COMMIT配下でのみslotを取る。PK衝突ではなくguard条件で原子的に拒否する。戻り値はcommit()のwrites要素。
export function slotInsert(tenant, environment, operationId, deviceId) {
  return [`INSERT INTO mcs_auto_tenant_slots(tenant_id,environment,holder_operation_id,holder_device_id,acquired_at)
      SELECT ?,?,?,?, $NOW WHERE $COMMIT AND NOT EXISTS(SELECT 1 FROM mcs_auto_tenant_slots WHERE tenant_id=? AND environment=?)`,
    [tenant, environment, operationId, deviceId, tenant, environment]];
}

// slot解放は対象operationが保持していた場合だけ。unknown/未解決では呼ばない。
export function slotRelease(tenant, environment, operationId) {
  return [`DELETE FROM mcs_auto_tenant_slots WHERE tenant_id=? AND environment=? AND holder_operation_id=? AND $COMMIT`,
    [tenant, environment, operationId]];
}

// --- durable dedupe(request_commits 24hを越える正本) ---
export function startRequest(repo, tenant, device, requestId) {
  return repo.one(tenant, 'SELECT * FROM mcs_auto_start_requests WHERE tenant_id=? AND device_id=? AND request_id=?', [device, requestId]);
}
export function operation(repo, tenant, device, operationId) {
  return repo.one(tenant, 'SELECT * FROM mcs_auto_operations WHERE tenant_id=? AND device_id=? AND operation_id=?', [device, operationId]);
}
export function attempt(repo, tenant, installation, device, attemptKey) {
  return repo.one(tenant, 'SELECT * FROM mcs_auto_attempts WHERE tenant_id=? AND installation_id=? AND device_id=? AND attempt_key=?', [installation, device, attemptKey]);
}
export function enrollment(repo, tenant, installation, device, realmEpoch) {
  return repo.one(tenant, 'SELECT * FROM mcs_auto_enrollments WHERE tenant_id=? AND installation_id=? AND device_id=? AND realm_epoch=?', [installation, device, realmEpoch]);
}
export function activeAutoOperation(repo, tenant, device) {
  return repo.one(tenant, `SELECT operation_id,phase FROM mcs_auto_operations WHERE tenant_id=? AND device_id=? AND phase IN (${AUTO_UNRESOLVED_PHASES.map(p => `'${p}'`).join(',')})`, [device]);
}
