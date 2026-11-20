import { HttpError, exactFields, digest } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { caseGuard } from './cases.js';
import { SUPPORT_CONSENT, CAPABILITY_REVISION, DIAGNOSTIC_IDS, canonical, actorRef, hashIntent, hashApproval, hashPayload, validateOperation, validateApproval, validateGrant, validateDiagnosticResult } from './contracts.js';
import { signSupportPayload } from './signatures.js';
import { localConsentGuard } from './consent.js';
import { packed } from '../diagnostics/shared.js';

const clockSQL='(unixepoch()*1000)';
const check=(value,status=400,code='INVALID_SUPPORT_REQUEST')=>{if(!value)throw new HttpError(status,code);};
const positive=v=>Number.isSafeInteger(v)&&v>0;
const hash=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const deny=()=>{throw new HttpError(403,'SCOPE_DENIED');};
const actor=row=>({issuer:row.requester_issuer,subject:row.requester_subject});
const approver=row=>({issuer:row.approver_issuer,subject:row.approver_subject});
const scopeOf=(s,device,caseId)=>({tenant:s.tenant,installation:s.installation,device_id:device,environment:s.environment,case_id:caseId});
const result=row=>({operation_id:row.operation_id,case_id:row.case_id,diagnostic_id:JSON.parse(row.intent).params.diagnostic_id,state:row.state,intent_hash:row.intent_hash,payload_hash:row.payload_hash,expires_at:row.expires_at,state_revision:row.state_revision});

function operationGuard(env,s,row,{approval=true,read=false}={}) {
  const intent=JSON.parse(row.intent);
  const g=caseGuard(env,s,{caseId:row.case_id,deviceId:row.device_id,actor:actor(row),permission:read?'case.read':'case.operate',diagnosticId:read?null:intent.params.diagnostic_id,caseEpoch:read?null:intent.case_epoch,consentEpoch:read?null:intent.local_consent_epoch});
  if(!approval)return g;
  const a=caseGuard(env,s,{caseId:row.case_id,deviceId:row.device_id,actor:approver(row),permission:'case.approve',diagnosticId:intent.params.diagnostic_id,caseEpoch:intent.case_epoch,consentEpoch:intent.local_consent_epoch});
  return {sql:`(${g.sql}) AND (${a.sql})`,args:[...g.args,...a.args]};
}
function deviceOperationGuard(env,s,row,auth) {
  const current=operationGuard(env,s,row),intent=JSON.parse(row.intent),local=localConsentGuard(s,auth,{caseId:row.case_id,caseEpoch:intent.case_epoch,consentEpoch:intent.local_consent_epoch,requestedBy:row.requested_by});
  return {sql:`(${current.sql}) AND (${local.sql})`,args:[...current.args,...local.args]};
}

async function lookup(repo,s,operationId,device=null) {
  check(uuid(operationId));
  const row=await repo.one(s.tenant,'SELECT * FROM support_operations WHERE tenant_id=? AND operation_id=? AND installation_id=? AND environment=?'+(device?' AND device_id=?':''),[operationId,s.installation,s.environment,...(device?[device]:[])]);
  if(!row)deny();return row;
}

async function currentCase(env,s,repo,caseId,device,who,diagnosticId,caseEpoch,consentEpoch) {
  const guard=caseGuard(env,s,{caseId,deviceId:device,actor:who,permission:'case.operate',diagnosticId,caseEpoch,consentEpoch});
  const row=await repo.one(s.tenant,`SELECT c.*,v.local_consent_epoch,v.expires_at AS consent_expires_at FROM support_cases c JOIN support_case_consents v ON v.tenant_id=c.tenant_id AND v.case_id=c.case_id AND v.case_epoch=c.case_epoch
    WHERE c.tenant_id=? AND c.case_id=? AND c.device_id=? AND c.installation_id=? AND c.environment=? AND v.revoked_at IS NULL AND (${guard.sql})`,[caseId,device,s.installation,s.environment,...guard.args]);
  if(!row)deny();return {row,guard};
}

export async function proposeOperation(body,env,s,repo,admin,id,now,options={}) {
  exactFields(body,['operation_id','case_id','device_id','case_epoch','local_consent_epoch','diagnostic_id']);
  check(uuid(body.operation_id)&&uuid(body.case_id)&&uuid(body.device_id)&&positive(body.case_epoch)&&positive(body.local_consent_epoch)&&DIAGNOSTIC_IDS.includes(body.diagnostic_id));
  const {row:c,guard}=await currentCase(env,s,repo,body.case_id,body.device_id,admin,body.diagnostic_id,body.case_epoch,body.local_consent_epoch);
  const requestHash=options.requestHash??await digest(canonical(body)),existing=await repo.one(s.tenant,'SELECT * FROM support_operations WHERE tenant_id=? AND operation_id=?',[body.operation_id]);
  check(hash(requestHash));
  if(existing){check(existing.request_hash===requestHash&&existing.requested_by===await actorRef(admin),409,'SUPPORT_ID_CONFLICT');return {status:200,data:result(existing)};}
  const issued=Math.floor(now/1000)*1000,expires=Math.min(c.expires_at,c.consent_expires_at,issued+1800000);
  check(expires>issued,409,'SUPPORT_EXPIRED');
  const intent={schema_version:'sdc.support.operation.v1',operation_id:body.operation_id,product:'hermes-mcs',audience:env.AUDIENCE,
    ...scopeOf(s,body.device_id,body.case_id),type:'diagnostics.read',params:{diagnostic_id:body.diagnostic_id},purpose_code:c.purpose_code,
    capability_revision:CAPABILITY_REVISION,requested_by:await actorRef(admin),consent_revision:SUPPORT_CONSENT,realm_epoch:env.REALM_EPOCH,
    policy_epoch:c.policy_epoch,device_epoch:c.device_epoch,local_consent_epoch:body.local_consent_epoch,case_epoch:body.case_epoch,issued_at:issued,not_before:issued,expires_at:expires};
  const intentHash=await hashIntent(intent),apply=await releaseApplySlot(repo,s,body.device_id,body.case_id),auto=await autoUnresolvedSlot(repo,s,body.device_id);
  await repo.commit(s.tenant,id,now,'proposed',`(${guard.sql}) AND ?>$NOW AND NOT EXISTS(SELECT 1 FROM support_operations WHERE tenant_id=? AND operation_id=?)
    AND NOT EXISTS(SELECT 1 FROM support_operations WHERE tenant_id=? AND device_id=? AND state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown'))
    AND NOT EXISTS(SELECT 1 FROM support_restart_operations WHERE tenant_id=? AND device_id=? AND state IN ('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown'))
    AND NOT EXISTS(SELECT 1 FROM support_config_operations WHERE tenant_id=? AND device_id=? AND slot_held=1)
    AND NOT EXISTS(SELECT 1 FROM support_config_integrity_holds WHERE tenant_id=? AND device_id=?)
    AND (SELECT COUNT(*) FROM support_operations WHERE tenant_id=? AND case_id=?)+(SELECT COUNT(*) FROM support_restart_operations WHERE tenant_id=? AND case_id=?)+(SELECT COUNT(*) FROM support_config_operations WHERE tenant_id=? AND case_id=?)<20 AND (${auto.sql}) AND (${apply.sql})`,[...guard.args,expires,s.tenant,body.operation_id,s.tenant,body.device_id,s.tenant,body.device_id,s.tenant,body.device_id,s.tenant,body.device_id,s.tenant,body.case_id,s.tenant,body.case_id,s.tenant,body.case_id,...auto.args,...apply.args],[
    [`INSERT INTO support_operations(tenant_id,operation_id,case_id,installation_id,environment,device_id,request_hash,requested_by,requester_issuer,requester_subject,intent,intent_hash,state,created_at,expires_at,updated_at)
      SELECT ?,?,?,?,?,?,?,?,?,?,?,?,'proposed',$TIME,?,$TIME WHERE $COMMIT`,[s.tenant,body.operation_id,body.case_id,s.installation,s.environment,body.device_id,requestHash,intent.requested_by,admin.issuer,admin.subject,canonical(intent),intentHash,expires]],
  ],{admin:{...admin,subject:intent.requested_by,guard},audit:{action:'SUPPORT_OPERATION_PROPOSED',resource:body.device_id}});
  return {status:201,data:result(await lookup(repo,s,body.operation_id,body.device_id))};
}

export async function approveOperation(body,env,s,repo,admin,id,now,options={}) {
  exactFields(body,['operation_id','approval_id','intent_hash']);
  check(uuid(body.operation_id)&&uuid(body.approval_id)&&hash(body.intent_hash));
  const row=await lookup(repo,s,body.operation_id),intent=JSON.parse(row.intent);
  const requested=operationGuard(env,s,row,{approval:false});
  const approved=caseGuard(env,s,{caseId:row.case_id,deviceId:row.device_id,actor:admin,permission:'case.approve',diagnosticId:intent.params.diagnostic_id,caseEpoch:intent.case_epoch,consentEpoch:intent.local_consent_epoch});
  const guard={sql:`(${requested.sql}) AND (${approved.sql})`,args:[...requested.args,...approved.args]};
  if(!await repo.db.prepare('SELECT 1 AS permitted WHERE '+guard.sql).bind(...guard.args).first())deny();
  const requestHash=options.requestHash??await digest(canonical(body));check(hash(requestHash));
  check(body.intent_hash===row.intent_hash,409,'SUPPORT_ID_CONFLICT');
  if(row.approval_id){check(row.approval_id===body.approval_id&&row.approver_issuer===admin.issuer&&row.approver_subject===admin.subject&&row.approval_request_hash===requestHash,409,'SUPPORT_ID_CONFLICT');return {status:200,data:result(row)};}
  check(row.state==='proposed'&&row.expires_at>now,409,'SUPPORT_EXPIRED');
  const issued=Math.floor(now/1000)*1000;
  const approval={schema_version:'sdc.support.approval.v1',approval_id:body.approval_id,intent_hash:row.intent_hash,approved_by:await actorRef(admin),approval_kind:'individual',
    consent_revision:SUPPORT_CONSENT,realm_epoch:intent.realm_epoch,policy_epoch:intent.policy_epoch,device_epoch:intent.device_epoch,local_consent_epoch:intent.local_consent_epoch,case_epoch:intent.case_epoch,
    issued_at:issued,not_before:issued,expires_at:row.expires_at};
  approval.approval_hash=await hashApproval(approval);
  const payload={...intent,approved_by:approval.approved_by,approval_id:body.approval_id,approval_hash:approval.approval_hash};
  payload.payload_hash=await hashPayload(payload);validateOperation(payload,{now});
  await repo.commit(s.tenant,id,repo.now(),'approved',`(${guard.sql}) AND EXISTS(SELECT 1 FROM support_operations WHERE tenant_id=? AND operation_id=? AND state='proposed' AND intent_hash=? AND expires_at>$NOW)`,[...guard.args,s.tenant,row.operation_id,row.intent_hash],[
    [`UPDATE support_operations SET state='approved',approval_id=?,approval_request_hash=?,approval_hash=?,approval=?,approver_issuer=?,approver_subject=?,payload=?,payload_hash=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT`,
      [body.approval_id,requestHash,approval.approval_hash,canonical(approval),admin.issuer,admin.subject,canonical(payload),payload.payload_hash,s.tenant,row.operation_id]],
  ],{admin:{...admin,subject:approval.approved_by,guard},audit:{action:'SUPPORT_OPERATION_APPROVED',resource:row.device_id}});
  return {status:200,data:result(await lookup(repo,s,row.operation_id))};
}

const deviceAllowed=auth=>{auth.allowed="d.state='active' AND c.status='active'";};
async function replay(repo,s,auth,requestId,kind,caseId) {
  const prior=await repo.one(s.tenant,'SELECT * FROM support_device_requests WHERE tenant_id=? AND device_id=? AND request_id=?',[auth.device,requestId]);
  if(prior)check(prior.kind===kind&&prior.case_id===caseId&&prior.body_hash===auth.bodyHash,409,'SUPPORT_ID_CONFLICT');
  return prior;
}
const saveRequest=(s,auth,requestId,kind,caseId,operationId,data)=>[
  `INSERT INTO support_device_requests(tenant_id,device_id,request_id,case_id,kind,body_hash,operation_id,response,created_at) SELECT ?,?,?,?,?,?,?,?,$TIME WHERE $COMMIT`,
  [s.tenant,auth.device,requestId,caseId,kind,auth.bodyHash,operationId,canonical(data)],
];
async function deviceCommit(repo,s,auth,id,kind,guard,writes,resource) {
  deviceAllowed(auth);
  const current=packed(guard);
  await repo.commit(s.tenant,id,repo.now(),kind,current.sql,current.args,writes,{auth,audit:{action:'SUPPORT_'+kind.toUpperCase(),resource}});
}
async function recordedCommit(repo,s,auth,id,kind,guard,writes,requestId,caseId,data) {
  try {await deviceCommit(repo,s,auth,id,kind,guard,writes,auth.device);return data;}
  catch(error) {
    const saved=await replay(repo,s,auth,requestId,kind==='polled'?'poll':kind==='admitted'?'admit':kind==='grant_consumed'?'grant':'report',caseId);
    if(!saved)throw error;
    await deviceCommit(repo,s,auth,crypto.randomUUID(),'reconciled',guard.replay??guard,[],auth.device);
    return JSON.parse(saved.response);
  }
}
const boundedRequests=(s,auth,caseId)=>({sql:'(SELECT COUNT(*) FROM support_device_requests WHERE tenant_id=? AND device_id=? AND case_id=?)<240',args:[s.tenant,auth.device,caseId]});

async function publicationApproval(row,now) {
  const approval=JSON.parse(row.approval),payload=JSON.parse(row.payload);validateApproval(approval,{now});validateOperation(payload,{now});
  check(approval.approval_kind==='individual'&&approval.intent_hash===row.intent_hash&&await hashIntent(payload)===row.intent_hash&&
    approval.approval_id===row.approval_id&&approval.approval_id===payload.approval_id&&approval.approved_by===payload.approved_by&&
    approval.approved_by===await actorRef(approver(row))&&approval.approval_hash===row.approval_hash&&approval.approval_hash===payload.approval_hash&&
    await hashApproval(approval)===approval.approval_hash&&await hashPayload(payload)===row.payload_hash&&payload.payload_hash===row.payload_hash&&
    approval.issued_at>=payload.issued_at&&approval.expires_at<=payload.expires_at&&
    ['realm_epoch','policy_epoch','device_epoch','local_consent_epoch','case_epoch','consent_revision'].every(k=>approval[k]===payload[k]),503,'SUPPORT_APPROVAL_UNAVAILABLE');
  return approval;
}

export async function pollOperations(body,env,s,repo,auth,id,now,signing) {
  exactFields(body,['schema_version','poll_id','case_id','capability_revision','local_consent_epoch']);
  check(body.schema_version==='sdc.support.v1'&&uuid(body.poll_id)&&uuid(body.case_id)&&body.capability_revision===CAPABILITY_REVISION&&positive(body.local_consent_epoch));
  const prior=await replay(repo,s,auth,body.poll_id,'poll',body.case_id);
  // operation無しの応答を保存したpollリプレイでは行選択をしない。後から別operationが
  // 作られていると、その行のrequesterガードが保存済み応答の再生を403で塞ぐため。
  const rows=prior&&!prior.operation_id?[]:await repo.rows(s.tenant,`SELECT * FROM support_operations WHERE tenant_id=? AND device_id=? AND case_id=? AND installation_id=? AND environment=? AND ${prior?.operation_id?'operation_id=?':"state IN ('approved','queued')"} ORDER BY created_at,operation_id LIMIT 1`,[auth.device,body.case_id,s.installation,s.environment,...(prior?.operation_id?[prior.operation_id]:[])]);
  const row=rows[0];
  // A poll with no operation still needs the case's current assignee and customer consent.
  const c=await repo.one(s.tenant,'SELECT creator_issuer,creator_subject,case_epoch FROM support_cases WHERE tenant_id=? AND case_id=? AND device_id=? AND installation_id=? AND environment=?',[body.case_id,auth.device,s.installation,s.environment]);
  if(!c)deny();
  let guard=row?deviceOperationGuard(env,s,row,auth):caseGuard(env,s,{caseId:body.case_id,deviceId:auth.device,actor:{issuer:c.creator_issuer,subject:c.creator_subject},permission:'case.operate',caseEpoch:c.case_epoch,consentEpoch:body.local_consent_epoch});
  if(!row){const local=localConsentGuard(s,auth,{caseId:body.case_id,caseEpoch:c.case_epoch,consentEpoch:body.local_consent_epoch});guard={sql:`(${guard.sql}) AND (${local.sql})`,args:[...guard.args,...local.args]};}
  if(row)check(JSON.parse(row.intent).local_consent_epoch===body.local_consent_epoch,403,'SCOPE_DENIED');
  const publish=!prior&&row?.state==='approved'&&row.expires_at>now;
  const approval=row&&row.expires_at>now?await publicationApproval(row,now):null;
  const envelope=publish?await signSupportPayload(JSON.parse(row.payload),{...signing,purpose:'operation',now}):row?.envelope?JSON.parse(row.envelope):null;
  const data=prior?JSON.parse(prior.response):{schema_version:'sdc.support.v1',poll_id:body.poll_id,operation:row&&row.expires_at>now?envelope:null,approval};
  if(data.operation){
    check(row&&row.expires_at>now&&data.operation.payload===envelope?.payload&&canonical(data.approval)===canonical(approval),409,'SUPPORT_EXPIRED');
    guard={sql:`(${guard.sql}) AND EXISTS(SELECT 1 FROM support_operations WHERE tenant_id=? AND operation_id=? AND approval=? AND payload=?)`,args:[...guard.args,s.tenant,row.operation_id,row.approval,row.payload]};
  }
  const quota=boundedRequests(s,auth,body.case_id);
  const publication=publish?` AND EXISTS(SELECT 1 FROM support_operations WHERE tenant_id=? AND operation_id=? AND state='approved' AND payload_hash=? AND expires_at>$NOW)`:'';
  return recordedCommit(repo,s,auth,id,'polled',{sql:`(${guard.sql})${prior?'':` AND (${quota.sql}) AND NOT EXISTS(SELECT 1 FROM support_device_requests WHERE tenant_id=? AND device_id=? AND request_id=?)`}${publication}`,args:[...guard.args,...(prior?[]:[...quota.args,s.tenant,auth.device,body.poll_id]),...(publish?[s.tenant,row.operation_id,row.payload_hash]:[])],replay:guard},prior?[]:[
    ...(publish?[["UPDATE support_operations SET state='queued',envelope=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT",[canonical(envelope),s.tenant,row.operation_id]]]:[]),
    saveRequest(s,auth,body.poll_id,'poll',body.case_id,row?.operation_id??null,data),
  ],body.poll_id,body.case_id,data);
}

export async function admitOperation(body,env,s,repo,auth,id) {
  exactFields(body,['schema_version','admission_id','operation_id','payload_hash','receipt_id','local_consent_epoch','owner_generation']);
  check(body.schema_version==='sdc.support.v1'&&uuid(body.admission_id)&&uuid(body.operation_id)&&uuid(body.receipt_id)&&hash(body.payload_hash)&&positive(body.local_consent_epoch)&&typeof body.owner_generation==='string'&&/^[0-9a-f]{32}$/.test(body.owner_generation));
  const row=await lookup(repo,s,body.operation_id,auth.device),intent=JSON.parse(row.intent),guard=deviceOperationGuard(env,s,row,auth);
  check(row.payload_hash===body.payload_hash&&intent.local_consent_epoch===body.local_consent_epoch,409,'SUPPORT_ID_CONFLICT');
  const prior=await replay(repo,s,auth,body.admission_id,'admit',row.case_id),data=prior?JSON.parse(prior.response):{schema_version:'sdc.support.v1',operation_id:row.operation_id,receipt_id:body.receipt_id,state:'locally_admitted'};
  const quota=boundedRequests(s,auth,row.case_id),auto=prior?{sql:'1=1',args:[]}:await autoUnresolvedSlot(repo,s,auth.device);
  return recordedCommit(repo,s,auth,id,'admitted',{sql:`(${guard.sql}) AND EXISTS(SELECT 1 FROM support_operations WHERE tenant_id=? AND operation_id=? AND expires_at>$NOW AND ${prior?'receipt_id=? AND admission_id=?':"state='queued' AND receipt_id IS NULL"})${prior?'':` AND (${quota.sql}) AND (${auto.sql})`}`,args:[...guard.args,s.tenant,row.operation_id,...(prior?[body.receipt_id,body.admission_id]:[...quota.args,...auto.args])],replay:guard},prior?[]:[
    [`UPDATE support_operations SET state='locally_admitted',receipt_id=?,admission_id=?,owner_generation=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT`,[body.receipt_id,body.admission_id,body.owner_generation,s.tenant,row.operation_id]],
    saveRequest(s,auth,body.admission_id,'admit',row.case_id,row.operation_id,data),
  ],body.admission_id,row.case_id,data);
}

/**
 * R5b's slot, hold and case-total terms for the older families. Without 0019 no apply row, slot or hold can exist, so the
 * term is empty; with it, the same conditions the 0019 triggers enforce are checked first so a conflict is a known 409.
 */
export async function releaseApplySlot(repo,s,device,caseId) {
  if(!await repo.db.prepare("SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='release_apply_operations'").first())return {sql:'1=1',args:[]};
  return {sql:`NOT EXISTS(SELECT 1 FROM release_apply_operations WHERE tenant_id=? AND device_id=? AND slot_held=1) AND NOT EXISTS(SELECT 1 FROM release_apply_integrity_holds WHERE tenant_id=? AND device_id=?)
    AND (SELECT COUNT(*) FROM support_operations WHERE tenant_id=? AND case_id=?)+(SELECT COUNT(*) FROM support_restart_operations WHERE tenant_id=? AND case_id=?)+(SELECT COUNT(*) FROM support_config_operations WHERE tenant_id=? AND case_id=?)+(SELECT COUNT(*) FROM release_apply_operations WHERE tenant_id=? AND case_id=?)<20`,
    args:[s.tenant,device,s.tenant,device,s.tenant,caseId,s.tenant,caseId,s.tenant,caseId,s.tenant,caseId]};
}
/** mcs-auto v3の未解決device operation。0020未適用のDBでは空(1=1)を返す。 */
export async function autoUnresolvedSlot(repo,s,device) {
  if(!await repo.db.prepare("SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='mcs_auto_operations'").first())return {sql:'1=1',args:[]};
  return {sql:`NOT EXISTS(SELECT 1 FROM mcs_auto_operations WHERE tenant_id=? AND device_id=? AND (slot_held=1 OR phase IN ('signing_reserved','grant_issued','started','reported','unknown')))`,args:[s.tenant,device]};
}
export function grantWindow(env,s,row,table='support_operations') {
  check(['support_operations','support_restart_operations','support_config_operations','release_apply_operations'].includes(table));
  const args=[s.tenant,row.operation_id];
  const actorUntil=(who,assigned)=>{
    args.push(s.tenant,who.issuer,who.subject);
    let sql=`CASE WHEN EXISTS(SELECT 1 FROM admin_memberships WHERE tenant_id=? AND issuer=? AND subject=? AND active=1 AND role='operator_owner' AND tenant_id='self') THEN 9007199254740991 ELSE COALESCE((SELECT MAX(g.expires_at) FROM admin_scope_grants g JOIN tenant_contracts t ON t.tenant_id=g.tenant_id WHERE g.tenant_id=? AND g.issuer=? AND g.subject=? AND g.installation_id=? AND g.environment=? AND g.permission='support.operate' AND (g.scope_kind='installation' OR g.scope_kind='device' AND g.device_id=?) AND g.policy_epoch=t.policy_epoch AND g.realm_epoch=? AND g.revoked_at IS NULL AND g.not_before<=${clockSQL} AND g.expires_at>${clockSQL}),0) END`;
    args.push(s.tenant,who.issuer,who.subject,s.installation,s.environment,row.device_id,env.REALM_EPOCH);
    if(assigned){sql=`MIN(${sql},COALESCE((SELECT MAX(a.expires_at) FROM support_case_assignees a WHERE a.tenant_id=? AND a.case_id=? AND a.issuer=? AND a.subject=? AND a.permission='case.operate' AND a.case_epoch=c.case_epoch AND a.revoked_at IS NULL AND a.not_before<=${clockSQL} AND a.expires_at>${clockSQL}),0))`;args.push(s.tenant,row.case_id,who.issuer,who.subject);}
    return sql;
  };
  const requested=actorUntil(actor(row),true),approved=actorUntil(approver(row),false);
  const consentApprover=`CASE WHEN o.tenant_id='self' THEN 9007199254740991 ELSE COALESCE((SELECT MAX(g.expires_at) FROM admin_scope_grants g WHERE g.tenant_id=o.tenant_id AND g.issuer=v.approver_issuer AND g.subject=v.approver_subject AND g.permission='support.operate' AND g.installation_id=o.installation_id AND g.environment=o.environment AND g.policy_epoch=c.policy_epoch AND g.realm_epoch=c.realm_epoch AND g.revoked_at IS NULL AND g.not_before<=${clockSQL} AND g.expires_at>${clockSQL} AND (g.scope_kind='installation' OR g.scope_kind='device' AND g.device_id=o.device_id)),0) END`;
  return {sql:`SELECT MIN(o.expires_at,json_extract(o.approval,'$.expires_at'),c.expires_at,v.expires_at,${requested},${approved},${consentApprover},COALESCE((SELECT consent_expires_at FROM tenant_contracts WHERE tenant_id=o.tenant_id),9007199254740991)) FROM ${table} o JOIN support_cases c ON c.tenant_id=o.tenant_id AND c.case_id=o.case_id JOIN support_case_consents v ON v.tenant_id=c.tenant_id AND v.case_id=c.case_id AND v.case_epoch=c.case_epoch AND v.revoked_at IS NULL WHERE o.tenant_id=? AND o.operation_id=?`,args:[...args.slice(2),...args.slice(0,2)]};
}

export async function grantOperation(body,env,s,repo,auth,id,now,signing) {
  exactFields(body,['schema_version','grant_request_id','operation_id','payload_hash','receipt_id','admission_id']);
  check(body.schema_version==='sdc.support.v1'&&uuid(body.grant_request_id)&&uuid(body.operation_id)&&uuid(body.receipt_id)&&uuid(body.admission_id)&&hash(body.payload_hash));
  const row=await lookup(repo,s,body.operation_id,auth.device),guard=deviceOperationGuard(env,s,row,auth),intent=JSON.parse(row.intent);
  check(row.payload_hash===body.payload_hash&&row.receipt_id===body.receipt_id&&row.admission_id===body.admission_id,409,'SUPPORT_ID_CONFLICT');
  const prior=await replay(repo,s,auth,body.grant_request_id,'grant',row.case_id);
  const window=grantWindow(env,s,row),limit=await repo.db.prepare(window.sql).bind(...window.args).first();
  const deadline=Object.values(limit??{})[0]??0;
  if(prior){
    const data=JSON.parse(prior.response);
    const active=row.grant_request_id===body.grant_request_id&&row.grant_expires_at>now&&deadline>=row.grant_expires_at;
    await deviceCommit(repo,s,auth,id,'grant_replayed',guard,[],auth.device);
    return active?data:{schema_version:'sdc.support.v1',operation_id:row.operation_id,state:row.state,grant:null};
  }
  check(row.state==='locally_admitted'&&row.grant_id===null,409,'SUPPORT_ID_CONFLICT');
  const issued=Math.floor(now/1000)*1000,expires=Math.min(issued+30000,deadline);
  check(expires>repo.now(),409,'SUPPORT_EXPIRED');
  const grant={schema_version:'sdc.support.execution-grant.v1',grant_id:crypto.randomUUID(),grant_request_id:body.grant_request_id,operation_id:row.operation_id,payload_hash:row.payload_hash,
    ...scopeOf(s,auth.device,row.case_id),receipt_id:body.receipt_id,admission_id:body.admission_id,owner_generation:row.owner_generation,approval_hash:row.approval_hash,
    realm_epoch:intent.realm_epoch,policy_epoch:intent.policy_epoch,device_epoch:intent.device_epoch,local_consent_epoch:intent.local_consent_epoch,case_epoch:intent.case_epoch,issued_at:issued,not_before:issued,expires_at:expires};
  validateGrant(grant,{now});
  const envelope=await signSupportPayload(grant,{...signing,purpose:'execution-grant',now});
  const data={schema_version:'sdc.support.v1',operation_id:row.operation_id,state:'grant_consumed',grant:envelope},quota=boundedRequests(s,auth,row.case_id),auto=await autoUnresolvedSlot(repo,s,auth.device);
  return recordedCommit(repo,s,auth,id,'grant_consumed',{sql:`(${guard.sql}) AND ?>$NOW AND ?<=(${window.sql}) AND (${quota.sql}) AND NOT EXISTS(SELECT 1 FROM support_config_integrity_holds WHERE tenant_id=? AND device_id=?) AND EXISTS(SELECT 1 FROM support_operations WHERE tenant_id=? AND operation_id=? AND state='locally_admitted' AND receipt_id=? AND admission_id=? AND payload_hash=? AND grant_id IS NULL) AND (${auto.sql})`,args:[...guard.args,expires,expires,...window.args,...quota.args,s.tenant,auth.device,s.tenant,row.operation_id,body.receipt_id,body.admission_id,body.payload_hash,...auto.args],replay:{sql:`(${guard.sql}) AND EXISTS(SELECT 1 FROM support_operations WHERE tenant_id=? AND operation_id=? AND grant_request_id=? AND grant_expires_at>$NOW AND grant_expires_at<=(${window.sql}))`,args:[...guard.args,s.tenant,row.operation_id,body.grant_request_id,...window.args]}},[
    [`UPDATE support_operations SET state='grant_consumed',grant_request_id=?,grant_id=?,grant_envelope=?,grant_expires_at=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT`,[body.grant_request_id,grant.grant_id,canonical(envelope),expires,s.tenant,row.operation_id]],
    saveRequest(s,auth,body.grant_request_id,'grant',row.case_id,row.operation_id,data),
  ],body.grant_request_id,row.case_id,data);
}

export async function reportOperation(body,env,s,repo,auth,id,now) {
  exactFields(body,['schema_version','report_id','operation_id','payload_hash','receipt_id','state_revision','state','observed_at','result']);
  check(body.schema_version==='sdc.support.v1'&&uuid(body.report_id)&&uuid(body.operation_id)&&uuid(body.receipt_id)&&hash(body.payload_hash)&&positive(body.state_revision)&&['running','succeeded','failed','unknown'].includes(body.state)&&positive(body.observed_at)&&body.observed_at<=now+300000);
  const row=await lookup(repo,s,body.operation_id,auth.device);
  check(row.payload_hash===body.payload_hash&&row.receipt_id===body.receipt_id&&row.grant_id!==null,409,'SUPPORT_ID_CONFLICT');
  const prior=await replay(repo,s,auth,body.report_id,'report',row.case_id);
  if(!prior)check(body.observed_at>=row.created_at,409,'SUPPORT_STATE_CONFLICT');
  const intent=JSON.parse(row.intent),current=operationGuard(env,s,row);
  const permitted=await repo.db.prepare('SELECT 1 AS permitted WHERE '+current.sql).bind(...current.args).first();
  // 権限失効後はrestart側と同じく証拠(result)なしの成功/失敗を受理せずunknownのみ許可。
  if(!permitted)check(body.result===null&&body.state==='unknown',403,'SCOPE_DENIED');
  if(body.result!==null){validateDiagnosticResult(body.result,{now});check(body.result.diagnostic_id===intent.params.diagnostic_id&&body.result.generated_at===body.observed_at&&body.state==='succeeded',400,'INVALID_SUPPORT_RESULT');}
  if(body.state==='succeeded'&&permitted)check(body.result!==null,400,'DIAGNOSTIC_RESULT_REQUIRED');
  const data=prior?JSON.parse(prior.response):{schema_version:'sdc.support.v1',operation_id:row.operation_id,receipt_id:row.receipt_id,state:body.state,state_revision:body.state_revision};
  const contentGuard=permitted?current:{sql:'1=1',args:[]},quota=boundedRequests(s,auth,row.case_id);
  // Reconciliation accepts only fixed status for this already consumed receipt; device/realm auth still applies in commit.
  const guard={sql:`(${contentGuard.sql}) AND EXISTS(SELECT 1 FROM support_operations WHERE tenant_id=? AND operation_id=? AND grant_id IS NOT NULL AND receipt_id=? AND payload_hash=?${prior?'':" AND state IN ('grant_consumed','running','unknown') AND state_revision<?"})${prior?'':` AND (${quota.sql})`}`,args:[...contentGuard.args,s.tenant,row.operation_id,body.receipt_id,body.payload_hash,...(prior?[]:[body.state_revision,...quota.args])]};
  const writes=prior?[]:[
    [`UPDATE support_operations SET state=?,state_revision=?,observed_at=MAX(COALESCE(observed_at,0),?),updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT`,[body.state,body.state_revision,body.observed_at,s.tenant,row.operation_id]],
    saveRequest(s,auth,body.report_id,'report',row.case_id,row.operation_id,data),
  ];
  if(!prior&&body.result!==null)writes.push([`INSERT INTO support_diagnostic_results(tenant_id,operation_id,case_id,device_id,diagnostic_id,result_hash,result,created_at,expires_at) SELECT ?,?,?,?,?,?,?,$TIME,$TIME+604800000 WHERE $COMMIT`,[s.tenant,row.operation_id,row.case_id,auth.device,intent.params.diagnostic_id,await digest(canonical(body.result)),canonical(body.result)]]);
  guard.replay={sql:`(${contentGuard.sql}) AND EXISTS(SELECT 1 FROM support_operations WHERE tenant_id=? AND operation_id=? AND receipt_id=? AND grant_id IS NOT NULL)`,args:[...contentGuard.args,s.tenant,row.operation_id,body.receipt_id]};
  return recordedCommit(repo,s,auth,id,'reported',guard,writes,body.report_id,row.case_id,data);
}

export async function readOperations(body,env,s,repo,admin) {
  exactFields(body,['case_id','device_id']);check(uuid(body.case_id)&&uuid(body.device_id));
  const guard=caseGuard(env,s,{caseId:body.case_id,deviceId:body.device_id,actor:admin,permission:'case.read'});
  if(!await repo.db.prepare('SELECT 1 AS permitted WHERE '+guard.sql).bind(...guard.args).first())deny();
  const rows=await repo.rows(s.tenant,`SELECT o.*,CASE WHEN r.expires_at>${clockSQL} THEN r.result ELSE NULL END AS diagnostic_result FROM support_operations o LEFT JOIN support_diagnostic_results r ON r.tenant_id=o.tenant_id AND r.operation_id=o.operation_id WHERE o.tenant_id=? AND o.case_id=? AND o.device_id=? AND (${guard.sql}) ORDER BY o.created_at DESC LIMIT 20`,[body.case_id,body.device_id,...guard.args]);
  const history=await repo.rows(s.tenant,`SELECT kind,operation_id,created_at FROM support_device_requests WHERE tenant_id=? AND case_id=? AND device_id=? AND (${guard.sql}) ORDER BY created_at DESC,request_id LIMIT 100`,[body.case_id,body.device_id,...guard.args]);
  const cases=await repo.rows(s.tenant,`SELECT kind,created_at FROM support_case_requests WHERE tenant_id=? AND case_id=? AND (${guard.sql}) ORDER BY created_at DESC,request_id LIMIT 100`,[body.case_id,...guard.args]);
  return {status:200,data:{case_id:body.case_id,operations:rows.map(row=>({...result(row),diagnostic:row.diagnostic_result?JSON.parse(row.diagnostic_result):null})),history:[...history,...cases].sort((a,b)=>b.created_at-a.created_at).slice(0,100)}};
}
