import { HttpError, exactFields, digest } from '../src/security.js';
import { uuid } from './crypto.js';
import { adminScopeGuard } from './tenancy.js';
import { diagnosticsRetentionWrites } from './diagnostics/events.js';
import { transferRetentionWrites } from './support/transfer-maintenance.js';
import { configRetentionWrites, configDestructionGuard } from './support/config-maintenance.js';
import { applyRetentionWrites, applyDestructionGuard } from './releases/apply.js';
import { historyRetentionWrites } from './history.js';
import { autoRetentionWrites } from './releases/auto/releases.js';
// 0019 may be absent on a database migrated before R5b; without its tables no apply state, slot or hold can exist.
const applyTables=async repo=>Boolean(await repo.db.prepare("SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='release_apply_operations'").first());
// 0021 may be absent on a database migrated before mcs-auto v3; without it no auto operation or health head can exist.
const autoHealthHeads=async repo=>Boolean(await repo.db.prepare("SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='mcs_auto_health_heads'").first());

const DAY=86400000;
const check=(ok,status=400,code='INVALID_LIFECYCLE')=>{if(!ok)throw new HttpError(status,code);};
const epoch=v=>typeof v==='string'&&/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/.test(v);
const reference=v=>typeof v==='string'&&/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/.test(v);
const hex=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
// fail-closed設計: tenant停止・retentionは単一installation前提(複数installation横断の
// 停止は対象分解の設計が未確定のため意図的に拒否)。0034でdevice制約はinstallation単位へ
// 緩和済みだが、tenant単位の停止処理はこの制約を維持する。
const installationGuard=`(SELECT COUNT(*) FROM installations WHERE tenant_id=?)=1 AND EXISTS(SELECT 1 FROM installations WHERE tenant_id=? AND installation_id=? AND environment=?)`;
const installationArgs=s=>[s.tenant,s.tenant,s.installation,s.environment];
function realmGuard(env,s) {
  if(env.REALM_EPOCH===undefined&&s.tenant==='self'&&env.CUSTOMER_ENABLED!=='true')return {sql:'EXISTS(SELECT 1 FROM realm_settings WHERE realm_id=1 AND initialized=0 AND realm_epoch IS NULL)',args:[]};
  check(epoch(env.REALM_EPOCH)&& (s.tenant==='self'||env.CUSTOMER_ENABLED==='true'),403,'SCOPE_DENIED');
  return {sql:'EXISTS(SELECT 1 FROM realm_settings WHERE realm_id=1 AND initialized=1 AND quarantine=0 AND realm_epoch=?)',args:[env.REALM_EPOCH]};
}
function scopeGuard(env,s,repo) {
  repo.tenant(s.tenant);
  check(typeof s.installation==='string'&&/^[a-z0-9][a-z0-9_-]{0,63}$/.test(s.installation)&&typeof s.environment==='string'&&/^[a-z0-9_-]{1,32}$/.test(s.environment),403,'SCOPE_DENIED');
  const realm=realmGuard(env,s);
  return {sql:`(${realm.sql}) AND ${installationGuard}`,args:[...realm.args,...installationArgs(s)]};
}
const receipt=row=>({status:202,data:{code:'stop_recorded',stop_id:row.stop_id,policy_epoch:row.policy_epoch,release_request_id:row.release_request_id}});
const systemAudit=(tenant,action,resource,result,policy=null)=>[
  `INSERT INTO audit_events(tenant_id,audit_id,actor_kind,actor_id,action,resource_id,epoch,result,created_at)
    SELECT ?,?,'system','lifecycle',?,?,?,?, $TIME WHERE $COMMIT`,[tenant,crypto.randomUUID(),action,resource,policy,result],
];

export async function requestTenantStop(body,env,s,repo,admin,id,now) {
  exactFields(body,['stop_id','confirm_tenant','reason_code','return_delete_ref','delete_after']);
  check(uuid(body.stop_id)&&body.confirm_tenant===s.tenant&&['CONSENT_WITHDRAWN','SERVICE_TERMINATED'].includes(body.reason_code));
  check(body.return_delete_ref===null&&body.delete_after===null||reference(body.return_delete_ref)&&Number.isSafeInteger(body.delete_after)&&body.delete_after>=0);
  check(s.tenant!=='self'&&Number.isSafeInteger(admin?.csrfExpiresAt),403,'SCOPE_DENIED');
  const scope=scopeGuard(env,s,repo);
  const authorization=adminScopeGuard(env,s,admin,{permission:'lifecycle.manage'});
  const membership=`(${scope.sql}) AND ?> (unixepoch()*1000) AND ?> (unixepoch()*1000) AND EXISTS(SELECT 1 FROM admin_memberships WHERE tenant_id=? AND issuer=? AND subject=? AND role='tenant_admin' AND active=1)`;
  const memberArgs=[...scope.args,admin.expiresAt,admin.csrfExpiresAt,s.tenant,admin.issuer,admin.subject];
  const permitted=()=>repo.db.prepare(`SELECT 1 AS permitted WHERE ${membership}`).bind(...memberArgs).first();
  check(await permitted(),403,'SCOPE_DENIED');
  const payloadHash=await digest(JSON.stringify({tenant:s.tenant,installation:s.installation,environment:s.environment,
    stop_id:body.stop_id,confirm_tenant:body.confirm_tenant,reason_code:body.reason_code,return_delete_ref:body.return_delete_ref,delete_after:body.delete_after}));
  const replay=async()=>{
    const row=await repo.one(s.tenant,`SELECT * FROM tenant_stops WHERE tenant_id=? AND stop_id=? AND (${membership})`,[body.stop_id,...memberArgs]);
    if(!row)return null;
    check(row.issuer===admin.issuer&&row.subject===admin.subject&&row.installation_id===s.installation&&row.environment===s.environment&&row.realm_epoch===env.REALM_EPOCH,403,'SCOPE_DENIED');
    check(row.payload_hash===payloadHash,409,'STOP_CONFLICT');
    return receipt(row);
  };
  const prior=await replay();if(prior)return prior;
  const contract=await repo.one(s.tenant,`SELECT policy_epoch,return_delete_ref FROM tenant_contracts WHERE tenant_id=? AND state='active' AND (${authorization.sql})`,authorization.args);
  check(contract,403,'SCOPE_DENIED');
  check(Number.isSafeInteger(contract.policy_epoch)&&contract.policy_epoch<Number.MAX_SAFE_INTEGER,409,'STATE_CONFLICT');
  check(body.return_delete_ref===null||body.return_delete_ref===contract.return_delete_ref,409,'STOP_CONFLICT');
  const policy=contract.policy_epoch+1,releaseId=crypto.randomUUID();
  const request={request_id:releaseId,stop_id:body.stop_id,tenant:s.tenant,installation:s.installation,environment:s.environment,policy_epoch:policy,realm_epoch:env.REALM_EPOCH};
  const requestHash=await digest(JSON.stringify(request));
  const guard=`(${scope.sql}) AND EXISTS(SELECT 1 FROM tenant_contracts WHERE tenant_id=? AND state='active' AND policy_epoch=? AND (? IS NULL OR return_delete_ref=?)) AND (? IS NULL OR ?>=$NOW) AND NOT EXISTS(SELECT 1 FROM tenant_stops WHERE tenant_id=? AND stop_id=?)`;
  try {
    await repo.commit(s.tenant,id,now,'stop_recorded',guard,[...scope.args,s.tenant,contract.policy_epoch,body.return_delete_ref,body.return_delete_ref,body.delete_after,body.delete_after,s.tenant,body.stop_id],[
      [`INSERT INTO tenant_stops(tenant_id,stop_id,payload_hash,installation_id,environment,issuer,subject,reason_code,policy_epoch,realm_epoch,return_delete_ref,delete_after,release_request_id,state,created_at)
        SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,'stopping',$TIME WHERE $COMMIT`,[s.tenant,body.stop_id,payloadHash,s.installation,s.environment,admin.issuer,admin.subject,body.reason_code,policy,env.REALM_EPOCH,body.return_delete_ref,body.delete_after,releaseId]],
      [`INSERT INTO tenant_release_requests(tenant_id,request_id,stop_id,request_hash,installation_id,environment,policy_epoch,realm_epoch,state,mode,created_at,updated_at)
        SELECT ?,?,?,?,?,?,?,?,'pending','active',$TIME,$TIME WHERE $COMMIT`,[s.tenant,releaseId,body.stop_id,requestHash,s.installation,s.environment,policy,env.REALM_EPOCH]],
      ["UPDATE tenant_contracts SET state='stopping',policy_epoch=policy_epoch+1,consent_epoch=consent_epoch+1,consent_expires_at=MIN(consent_expires_at,$TIME),stopped_at=$TIME,retention_until=?,updated_at=$TIME WHERE tenant_id=? AND $COMMIT",[body.delete_after,s.tenant]],
      ["UPDATE devices SET state=CASE WHEN state='revoked' THEN 'revoked' ELSE 'suspended' END,policy_epoch=policy_epoch+1 WHERE tenant_id=? AND $COMMIT",[s.tenant]],
      ["UPDATE device_credentials SET status='revoked',expires_at=MIN(COALESCE(expires_at,$TIME),$TIME) WHERE tenant_id=? AND $COMMIT",[s.tenant]],
      ["UPDATE admin_scope_grants SET revoked_at=COALESCE(revoked_at,$TIME) WHERE tenant_id=? AND $COMMIT",[s.tenant]],
      ["UPDATE support_cases SET state=CASE WHEN state='open' THEN 'canceled' ELSE state END,case_epoch=case_epoch+1,expires_at=MIN(expires_at,$TIME) WHERE tenant_id=? AND $COMMIT",[s.tenant]],
      ['UPDATE support_case_consents SET revoked_at=COALESCE(revoked_at,$TIME) WHERE tenant_id=? AND $COMMIT',[s.tenant]],
      ['UPDATE support_case_assignees SET revoked_at=COALESCE(revoked_at,$TIME) WHERE tenant_id=? AND $COMMIT',[s.tenant]],
      ["UPDATE provision_heads SET state='revoked',generation=generation+1,updated_at=$TIME WHERE tenant_id=? AND state='active' AND generation<2147483647 AND $COMMIT",[s.tenant]],
      ...(env.DIAGNOSTICS_ENABLED==='true'?diagnosticsRetentionWrites(s,{mode:'stop'}):[]),
      ...transferRetentionWrites(s,{mode:'stop'}),
      ...configRetentionWrites(s,{mode:'stop'}),
      ...(await applyTables(repo)?applyRetentionWrites(s,{mode:'stop'}):[]),
      ['UPDATE inventory_policies SET enabled=0,epoch=epoch+1 WHERE tenant_id=? AND $COMMIT',[s.tenant]],
      ["UPDATE inventory_snapshots SET state='rejected' WHERE tenant_id=? AND state='receiving' AND $COMMIT",[s.tenant]],
      ["UPDATE enrollments SET state='expired',token_expires_at=MIN(token_expires_at,$TIME),pending_expires_at=MIN(COALESCE(pending_expires_at,$TIME),$TIME) WHERE tenant_id=? AND state IN ('issued','claimed','admin_approved') AND $COMMIT",[s.tenant]],
    ],{admin:{...admin,guard:authorization},audit:{action:'TENANT_STOP_REQUESTED',resource:body.stop_id}});
  } catch(error) {
    if(error instanceof HttpError&&[403,409].includes(error.status)){const committed=await replay();if(committed)return committed;}
    throw error;
  }
  return receipt(await repo.one(s.tenant,'SELECT * FROM tenant_stops WHERE tenant_id=? AND stop_id=?',[body.stop_id]));
}

const bindingKeys=['request_id','stop_id','tenant','installation','environment','policy_epoch','realm_epoch','request_hash'];
const binding=row=>({request_id:row.request_id,stop_id:row.stop_id,tenant:row.tenant_id,installation:row.installation_id,environment:row.environment,policy_epoch:row.policy_epoch,realm_epoch:row.realm_epoch,request_hash:row.request_hash});
const bound=(result,request)=>result&&bindingKeys.every(key=>result[key]===request[key]);
const capable=adapter=>['exclusiveWriter','tenantScoped','authoritativeAbsence','tracksInFlightAdds','stableReceipts'].every(key=>adapter?.capabilities?.[key]===true)&&typeof adapter.releaseOwned==='function'&&typeof adapter.inspectOwned==='function';

export async function reconcileTenantStop(env,s,repo,{restrictions}={}) {
  const scope=scopeGuard(env,s,repo);
  const rows=await repo.rows(s.tenant,`SELECT r.* FROM tenant_release_requests r JOIN tenant_stops t ON t.tenant_id=r.tenant_id AND t.stop_id=r.stop_id
    WHERE r.tenant_id=? AND r.installation_id=? AND r.environment=? AND t.installation_id=r.installation_id AND t.environment=r.environment
    AND t.policy_epoch=r.policy_epoch AND t.realm_epoch=r.realm_epoch AND t.release_request_id=r.request_id
    AND t.state='stopping' AND r.state!='confirmed_absent' AND (${scope.sql}) ORDER BY r.created_at,r.request_id LIMIT 100`,[s.installation,s.environment,...scope.args]);
  for(const row of rows) {
    const request=binding(row);
    const guard=`(${scope.sql}) AND EXISTS(SELECT 1 FROM tenant_contracts WHERE tenant_id=? AND state='stopping' AND policy_epoch=?)
      AND EXISTS(SELECT 1 FROM tenant_release_requests r JOIN tenant_stops t ON t.tenant_id=r.tenant_id AND t.stop_id=r.stop_id
        WHERE r.tenant_id=? AND r.request_id=? AND r.request_hash=? AND r.realm_epoch=? AND r.installation_id=? AND r.environment=?
        AND r.state!='confirmed_absent' AND t.state='stopping' AND t.release_request_id=r.request_id AND t.installation_id=r.installation_id
        AND t.environment=r.environment AND t.policy_epoch=r.policy_epoch AND t.realm_epoch=r.realm_epoch)`;
    const args=[...scope.args,s.tenant,row.policy_epoch,s.tenant,row.request_id,row.request_hash,env.REALM_EPOCH,s.installation,s.environment];
    if(row.realm_epoch!==env.REALM_EPOCH)continue;
    if(!capable(restrictions)) {
      await repo.commit(s.tenant,crypto.randomUUID(),repo.now(),'unknown',guard,args,[["UPDATE tenant_release_requests SET state='unknown',updated_at=$TIME WHERE tenant_id=? AND request_id=? AND state!='confirmed_absent' AND $COMMIT",[s.tenant,row.request_id]]]);
      continue;
    }
    if(row.dispatch_started_at===null&&row.mode==='active') {
      let claimed=false;
      try {
        await repo.commit(s.tenant,crypto.randomUUID(),repo.now(),'dispatching',guard+" AND EXISTS(SELECT 1 FROM tenant_release_requests WHERE tenant_id=? AND request_id=? AND state IN ('pending','unknown') AND dispatch_started_at IS NULL AND mode='active')",[...args,s.tenant,row.request_id],
          [["UPDATE tenant_release_requests SET state='dispatching',dispatch_started_at=$TIME,updated_at=$TIME WHERE tenant_id=? AND request_id=? AND $COMMIT",[s.tenant,row.request_id]]]);
        claimed=true;
      } catch(error) {if(!(error instanceof HttpError&&error.status===409))throw error;}
      if(claimed) {
        let providerReceipt=null;
        try {if(capable(restrictions)){const result=await restrictions.releaseOwned(request);if(bound(result,request)&&reference(result.receipt_id))providerReceipt=result.receipt_id;}} catch { /* An unknown dispatch is inspected, never blindly repeated. */ }
        await repo.commit(s.tenant,crypto.randomUUID(),repo.now(),'unknown',guard,args,
          [["UPDATE tenant_release_requests SET state='unknown',provider_receipt=COALESCE(provider_receipt,?),updated_at=$TIME WHERE tenant_id=? AND request_id=? AND state!='confirmed_absent' AND $COMMIT",[providerReceipt,s.tenant,row.request_id]]]);
      }
    }
    if(!capable(restrictions))continue;
    let proof;
    try {proof=await restrictions.inspectOwned(request);} catch {continue;}
    if(!bound(proof,request)||proof.complete!==true||proof.authoritative!==true||proof.all_adds_terminal!==true||proof.owned_remaining!==0||!hex(proof.proof_hash))continue;
    await repo.commit(s.tenant,crypto.randomUUID(),repo.now(),'confirmed_absent',guard,args,[
      ["UPDATE tenant_release_requests SET state='confirmed_absent',proof_hash=?,updated_at=$TIME WHERE tenant_id=? AND request_id=? AND $COMMIT",[proof.proof_hash,s.tenant,row.request_id]],
      ["UPDATE tenant_stops SET state='retention',released_at=$TIME WHERE tenant_id=? AND stop_id=? AND state='stopping' AND $COMMIT",[s.tenant,row.stop_id]],
      ["UPDATE tenant_contracts SET state='retention',updated_at=$TIME WHERE tenant_id=? AND state='stopping' AND $COMMIT",[s.tenant]],
      systemAudit(s.tenant,'TENANT_RESTRICTIONS_ABSENT',row.stop_id,'confirmed_absent',row.policy_epoch),
    ]);
  }
  return {checked:rows.length};
}

export async function runRetention(env,s,repo) {
  const scope=scopeGuard(env,s,repo);
  const exists=s.tenant==='self'?'1=1':'EXISTS(SELECT 1 FROM tenant_contracts WHERE tenant_id=?)';
  const guard=`(${scope.sql}) AND ${exists}`,args=[...scope.args,...(s.tenant==='self'?[]:[s.tenant])];
  const days=(field,fallback)=>`COALESCE((SELECT ${field} FROM tenant_contracts WHERE tenant_id=?),${fallback})`;
  const oldInventory=`received_at<$NOW-${days('inventory_days',30)}*${DAY}
    AND snapshot_id NOT IN (SELECT n.snapshot_id FROM inventory_snapshots n WHERE n.tenant_id=inventory_snapshots.tenant_id AND n.device_id=inventory_snapshots.device_id AND n.state IN ('complete','partial') ORDER BY n.fetched_at DESC,n.received_at DESC,n.snapshot_id DESC LIMIT 1)
    AND snapshot_id NOT IN (SELECT n.snapshot_id FROM inventory_snapshots n WHERE n.tenant_id=inventory_snapshots.tenant_id AND n.device_id=inventory_snapshots.device_id AND n.state='complete' ORDER BY n.fetched_at DESC,n.received_at DESC,n.snapshot_id DESC LIMIT 1)`;
  await repo.commit(s.tenant,crypto.randomUUID(),repo.now(),'retained',guard,args,[
    ["UPDATE support_cases SET state='expired',case_epoch=case_epoch+1 WHERE tenant_id=? AND state='open' AND expires_at<=$TIME AND $COMMIT",[s.tenant]],
    ['UPDATE support_diagnostic_results SET result=NULL WHERE tenant_id=? AND expires_at<=$TIME AND result IS NOT NULL AND $COMMIT',[s.tenant]],
    ["UPDATE support_restart_operations SET state='expired',updated_at=$TIME WHERE tenant_id=? AND grant_id IS NULL AND state IN ('proposed','approved','queued','locally_admitted') AND expires_at<=$TIME AND $COMMIT",[s.tenant]],
    ['UPDATE support_restart_results SET result=NULL WHERE tenant_id=? AND expires_at<=$TIME AND result IS NOT NULL AND $COMMIT',[s.tenant]],
    ...(env.DIAGNOSTICS_ENABLED==='true'?diagnosticsRetentionWrites(s,{mode:'expire'}):[]),
    ...transferRetentionWrites(s,{mode:'expire'}),
    ...configRetentionWrites(s,{mode:env.SUPPORT_ENABLED==='true'&&env.SUPPORT_CONFIG_ENABLED==='true'?'expire':'stop'}),
    ...(await applyTables(repo)?applyRetentionWrites(s,{mode:env.SUPPORT_ENABLED==='true'&&env.RELEASE_ENABLED==='true'&&env.RELEASE_APPLY_ENABLED==='true'?'expire':'stop'}):[]),
    ...(await autoHealthHeads(repo)?autoRetentionWrites(s,{mode:env.MCS_AUTO_ENABLED==='true'?'expire':'stop'}):[]),
    [`DELETE FROM heartbeat_transitions WHERE tenant_id=? AND received_at<$NOW-${days('heartbeat_days',30)}*${DAY} AND $COMMIT`,[s.tenant,s.tenant]],
    ...historyRetentionWrites(s.tenant,`$NOW-${days('heartbeat_days',30)}*${DAY}`),
    [`DELETE FROM device_telemetry_reports WHERE tenant_id=? AND received_at<$NOW-7*${DAY} AND $COMMIT`,[s.tenant]],
    [`DELETE FROM device_telemetry_metrics WHERE tenant_id=? AND received_at<$NOW-90*${DAY} AND $COMMIT`,[s.tenant]],
    [`DELETE FROM inventory_pages WHERE tenant_id=? AND (device_id,snapshot_id) IN (SELECT device_id,snapshot_id FROM inventory_snapshots WHERE tenant_id=? AND ${oldInventory}) AND $COMMIT`,[s.tenant,s.tenant,s.tenant]],
    [`DELETE FROM inventory_snapshots WHERE tenant_id=? AND ${oldInventory} AND $COMMIT`,[s.tenant,s.tenant]],
    [`DELETE FROM audit_events WHERE tenant_id=? AND created_at<$NOW-${days('audit_days',s.tenant==='self'?90:180)}*${DAY} AND $COMMIT`,[s.tenant,s.tenant]],
    [`DELETE FROM vulnerability_findings WHERE tenant_id=? AND resolved_at IS NOT NULL AND resolved_at<$NOW-${days('finding_days',180)}*${DAY}
      AND CASE WHEN json_valid(finding) THEN json_extract(finding,'$.resolution') ELSE NULL END IN ('fixed_verified','accepted_risk','withdrawn') AND $COMMIT`,[s.tenant,s.tenant]],
  ]);
  const eligible=await repo.one(s.tenant,"SELECT stop_id FROM tenant_stops WHERE tenant_id=? AND state='retention' AND delete_after IS NOT NULL AND delete_after<=(unixepoch()*1000) ORDER BY created_at LIMIT 1");
  if(!eligible)return {code:'retained',destroyed:false,diagnostics:'7d'};
  // An acknowledged tenant deletion must include private R2 objects, not just D1 payloads.
  if(await repo.one(s.tenant,"SELECT transfer_id FROM support_transfers WHERE tenant_id=? AND state!='deleted' LIMIT 1"))return {code:'retained',destroyed:false,diagnostics:'7d',transfers:'deletion_pending'};
  const configClear=configDestructionGuard(s);
  if(!await repo.db.prepare(`SELECT 1 AS clear WHERE ${configClear.sql}`).bind(...configClear.args).first())return {code:'retained',destroyed:false,diagnostics:'7d',configurations:'deletion_pending'};
  const applyPresent=await applyTables(repo),applyClear=applyPresent?applyDestructionGuard(s):{sql:'1=1',args:[]};
  if(!await repo.db.prepare(`SELECT 1 AS clear WHERE ${applyClear.sql}`).bind(...applyClear.args).first())return {code:'retained',destroyed:false,diagnostics:'7d',release_apply:'deletion_pending'};
  const destruction=`(${scope.sql}) AND EXISTS(SELECT 1 FROM tenant_stops t JOIN tenant_contracts c ON c.tenant_id=t.tenant_id JOIN tenant_release_requests r ON r.tenant_id=t.tenant_id AND r.stop_id=t.stop_id
    WHERE t.tenant_id=? AND t.stop_id=? AND t.state='retention' AND c.state='retention' AND t.return_delete_ref=c.return_delete_ref AND t.delete_after=c.retention_until AND t.delete_after<=$NOW
    AND t.policy_epoch=c.policy_epoch AND t.realm_epoch=? AND r.realm_epoch=t.realm_epoch AND r.policy_epoch=t.policy_epoch
    AND r.installation_id=t.installation_id AND r.environment=t.environment AND r.request_id=t.release_request_id
    AND r.state='confirmed_absent' AND r.proof_hash IS NOT NULL AND r.mode='active')
    AND NOT EXISTS(SELECT 1 FROM support_transfers WHERE tenant_id=? AND state!='deleted') AND (${configClear.sql}) AND (${applyClear.sql})`;
  await repo.commit(s.tenant,crypto.randomUUID(),repo.now(),'destroyed',destruction,[...scope.args,s.tenant,eligible.stop_id,env.REALM_EPOCH,s.tenant,...configClear.args,...applyClear.args],[
    ...['inventory_pages','inventory_snapshots','intelligence_status','vulnerability_findings','heartbeat_transitions','device_telemetry_reports','device_telemetry_metrics','device_telemetry_activity','nonces','ingest_receipts'].map(table=>[`DELETE FROM ${table} WHERE tenant_id=? AND $COMMIT`,[s.tenant]]),
    ...historyRetentionWrites(s.tenant),
    ['UPDATE support_diagnostic_results SET result=NULL WHERE tenant_id=? AND $COMMIT',[s.tenant]],
    ['UPDATE support_restart_results SET result=NULL WHERE tenant_id=? AND $COMMIT',[s.tenant]],
    ["UPDATE provision_heads SET state='revoked',generation=generation+1,updated_at=$TIME WHERE tenant_id=? AND state='active' AND generation<2147483647 AND $COMMIT",[s.tenant]],
    ...(env.DIAGNOSTICS_ENABLED==='true'?diagnosticsRetentionWrites(s,{mode:'destroy'}):[]),
    ...transferRetentionWrites(s,{mode:'destroy'}),
    ...configRetentionWrites(s,{mode:'destroy'}),
    ...(applyPresent?applyRetentionWrites(s,{mode:'destroy'}):[]),
    ["UPDATE device_credentials SET status='revoked',ciphertext='destroyed',kek_id='destroyed',fingerprint='destroyed' WHERE tenant_id=? AND $COMMIT",[s.tenant]],
    ["UPDATE devices SET state='revoked',alias='removed',snapshot=NULL,last_state_hash=NULL WHERE tenant_id=? AND $COMMIT",[s.tenant]],
    ["UPDATE enrollments SET state='expired',alias='removed',token_hash='destroyed:'||enrollment_id,fingerprint=NULL WHERE tenant_id=? AND $COMMIT",[s.tenant]],
    ["UPDATE inventory_policies SET enabled=0,public_packages='[]',epoch=epoch+1 WHERE tenant_id=? AND $COMMIT",[s.tenant]],
    ["UPDATE tenant_stops SET state='deleted',destroyed_at=$TIME WHERE tenant_id=? AND stop_id=? AND $COMMIT",[s.tenant,eligible.stop_id]],
    ["UPDATE tenant_contracts SET state='deleted',updated_at=$TIME WHERE tenant_id=? AND $COMMIT",[s.tenant]],
    systemAudit(s.tenant,'TENANT_DATA_DESTROYED',eligible.stop_id,'destroyed'),
  ]);
  return {code:'retained',destroyed:true,diagnostics:'7d'};
}

export async function quarantineRealm(env,repo,{expected_epoch,new_epoch,approval_id}) {
  check(epoch(expected_epoch)&&epoch(new_epoch)&&expected_epoch!==new_epoch&&uuid(approval_id));
  check(env.REALM_EPOCH===new_epoch,403,'REALM_BASELINE_REQUIRED');
  const payloadHash=await digest(JSON.stringify({expected_epoch,new_epoch,approval_id}));
  const prior=await repo.db.prepare('SELECT * FROM realm_restore_receipts WHERE approval_id=?').bind(approval_id).first();
  if(prior) {
    check(prior.payload_hash===payloadHash,409,'RESTORE_CONFLICT');
    const current=await repo.db.prepare('SELECT 1 AS quarantined FROM realm_settings WHERE realm_id=1 AND realm_epoch=? AND quarantine=1').bind(new_epoch).first();
    check(current,409,'RESTORE_CONFLICT');return {code:'quarantined',approval_id,realm_epoch:new_epoch};
  }
  // shortcut: tenantごとのbatch文数が増える。多顧客展開前に専用global停止SQLへ変更する。
  const supportTenants=(await repo.db.prepare('SELECT tenant_id FROM tenants ORDER BY tenant_id').all()).results;
  const diagnosticsTenants=env.DIAGNOSTICS_ENABLED==='true'?supportTenants:[];
  try {await repo.commit('self',crypto.randomUUID(),repo.now(),'quarantined','EXISTS(SELECT 1 FROM realm_settings WHERE realm_id=1 AND initialized=1 AND realm_epoch=?) AND NOT EXISTS(SELECT 1 FROM realm_restore_receipts WHERE approval_id=?)',[expected_epoch,approval_id],[
    ["INSERT INTO realm_restore_receipts SELECT ?,?,?,?,'quarantined',$TIME WHERE $COMMIT",[approval_id,payloadHash,expected_epoch,new_epoch]],
    ['UPDATE realm_settings SET realm_epoch=?,quarantine=1 WHERE realm_id=1 AND $COMMIT',[new_epoch]],
    ["UPDATE provision_heads SET state='revoked',generation=generation+1,updated_at=$TIME WHERE state='active' AND generation<2147483647 AND $COMMIT"],
    ["UPDATE devices SET state=CASE WHEN state='revoked' THEN 'revoked' ELSE 'suspended' END,policy_epoch=policy_epoch+1 WHERE $COMMIT"],
    ["UPDATE device_credentials SET status='revoked' WHERE $COMMIT"],
    ['UPDATE admin_scope_grants SET revoked_at=COALESCE(revoked_at,$TIME) WHERE $COMMIT'],
    ["UPDATE support_cases SET state=CASE WHEN state='open' THEN 'canceled' ELSE state END,case_epoch=case_epoch+1,expires_at=MIN(expires_at,$TIME) WHERE $COMMIT"],
    ['UPDATE support_case_consents SET revoked_at=COALESCE(revoked_at,$TIME) WHERE $COMMIT'],
    ['UPDATE support_case_assignees SET revoked_at=COALESCE(revoked_at,$TIME) WHERE $COMMIT'],
    ...diagnosticsTenants.flatMap(row=>diagnosticsRetentionWrites({tenant:row.tenant_id},{mode:'stop'})),
    ...supportTenants.flatMap(row=>transferRetentionWrites({tenant:row.tenant_id},{mode:'stop'})),
    ...supportTenants.flatMap(row=>configRetentionWrites({tenant:row.tenant_id},{mode:'stop'})),
    ...(await applyTables(repo)?supportTenants.flatMap(row=>applyRetentionWrites({tenant:row.tenant_id},{mode:'stop'})):[]),
    ['UPDATE inventory_policies SET enabled=0,epoch=epoch+1 WHERE $COMMIT'],
    ["UPDATE inventory_snapshots SET state='rejected' WHERE state='receiving' AND $COMMIT"],
    ["UPDATE enrollments SET state='expired',token_expires_at=MIN(token_expires_at,$TIME),pending_expires_at=MIN(COALESCE(pending_expires_at,$TIME),$TIME) WHERE state IN ('issued','claimed','admin_approved') AND $COMMIT"],
    ["UPDATE tenant_release_requests SET mode='reconcile_only',state=CASE WHEN state='confirmed_absent' THEN state ELSE 'unknown' END,updated_at=$TIME WHERE $COMMIT"],
    systemAudit('self','REALM_QUARANTINED',approval_id,'quarantined'),
  ]);} catch(error) {
    if(error instanceof HttpError&&error.status===409) {
      const committed=await repo.db.prepare('SELECT 1 AS committed FROM realm_restore_receipts r JOIN realm_settings s ON s.realm_id=1 WHERE r.approval_id=? AND r.payload_hash=? AND s.realm_epoch=? AND s.quarantine=1')
        .bind(approval_id,payloadHash,new_epoch).first();
      if(committed)return {code:'quarantined',approval_id,realm_epoch:new_epoch};
    }
    throw error;
  }
  return {code:'quarantined',approval_id,realm_epoch:new_epoch};
}
