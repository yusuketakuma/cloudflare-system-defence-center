import { HttpError, exactFields, strictJSON, digest } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { credentialRealmGuard } from '../tenancy.js';
import { canonical, actorRef } from './contracts.js';
import { caseGuard } from './cases.js';
import { consentPreviewContext } from './preview.js';
import { localConsentGuard } from './consent.js';
import { grantWindow, releaseApplySlot, autoUnresolvedSlot } from './operations.js';
import { validateRestartPreflight } from './restart-contracts.js';
import { RESTART_EXPECTED_FIELDS, validateRestartControl, validateRestartRegistration, validateRestartTypedPayload, validateRestartApproval, validateRestartAcceptance, validateRestartOutcome, hashRestartIntent, hashRestartApproval, hashRestartChangeBinding, hashRestartPreview, hashRestartPayload } from './restart-wire.js';
import { signRestartPayload, verifyRestartEnvelope } from './restart-signatures.js';

const VERSION='sdc.support.restart-response.v1',CLOCK='(unixepoch()*1000)',DAY=86400000;
const UNRESOLVED="('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown')";
const COMMON=['product',...RESTART_EXPECTED_FIELDS,'capability_revision','consent_revision'];
const check=(ok,status=403,code='SCOPE_DENIED')=>{if(!ok)throw new HttpError(status,code);};
const conflict=ok=>check(ok,409,'SUPPORT_ID_CONFLICT');
const pick=(v,keys)=>Object.fromEntries(keys.map(k=>[k,v[k]]));
const hash=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const positive=v=>Number.isSafeInteger(v)&&v>0;
async function adminHash(body,options) {const value=options?.requestHash??await digest(canonical(body));check(hash(value),400,'INVALID_RESTART_REQUEST');return value;}
const all=(...gs)=>({sql:gs.map(g=>`(${g.sql})`).join(' AND '),args:gs.flatMap(g=>g.args)});
const where=(sql,...args)=>({sql,args});
// Pack static predicates, not caller SQL, so the final current-authority CAS fits D1's parameter limit.
function packed(g) {
  let n=0;const sql=g.sql.replaceAll('$NOW',CLOCK).replace(/\?/g,()=>`json_extract(restart_binding.value,'$[${n++}]')`);
  check(n===g.args.length,503,'SUPPORT_GUARD_UNAVAILABLE');
  return {sql:`EXISTS(SELECT 1 FROM json_each(?) restart_binding WHERE ${sql})`,args:[canonical([g.args])]};
}
async function permitted(repo,g) {const guard=packed(g);return Boolean(await repo.db.prepare('SELECT 1 WHERE '+guard.sql).bind(...guard.args).first());}
const metadata=r=>pick(r,['operation_id','case_id','state','intent_hash','payload_hash','expires_at','state_revision']);
const operation=async(repo,s,id,device=null)=>{
  const r=await repo.one(s.tenant,'SELECT * FROM support_restart_operations WHERE tenant_id=? AND operation_id=? AND installation_id=? AND environment=?'+(device?' AND device_id=?':''),[id,s.installation,s.environment,...(device?[device]:[])]);
  check(r);return r;
};
function deviceAuth(env,s,auth) {
  auth.allowed="d.state='active' AND c.status='active' AND d.installation_id=? AND d.environment=?";
  auth.allowedArgs=[s.installation,s.environment];auth.realmGuard=credentialRealmGuard(env,s);
}
async function commit(repo,s,id,code,g,writes,{auth,admin}={}) {
  const guard=packed(g);if(admin)check(Number.isSafeInteger(admin.csrfExpiresAt));
  await repo.commit(s.tenant,id,repo.now(),code,guard.sql,guard.args,writes,{auth,admin:admin?{...admin,subject:await actorRef(admin),guard}:undefined,audit:{action:'SUPPORT_RESTART_'+code.toUpperCase(),resource:auth?.device??s.installation}});
}
function registryView(r) {
  return {schema_version:'sdc.support.restart-registration.v1',product:'hermes-mcs',tenant:r.tenant_id,installation:r.installation_id,device_id:r.device_id,environment:r.environment,
    ...pick(r,['service_id','effects_profile','service_revision','state','realm_epoch','policy_epoch','device_epoch','not_before','expires_at']),causal_evidence_supported:r.causal_evidence_supported===1};
}
async function registration(repo,s,device,revision) {
  const row=await repo.one(s.tenant,'SELECT * FROM support_restart_registrations WHERE tenant_id=? AND device_id=? AND service_revision=? AND installation_id=? AND environment=?',[device,revision,s.installation,s.environment]);
  check(row);return registryView(row);
}
function contextGuard(s,b) {
  return where(`EXISTS(SELECT 1 FROM support_restart_registrations r JOIN devices d ON d.tenant_id=r.tenant_id AND d.device_id=r.device_id
    JOIN device_credentials c ON c.tenant_id=d.tenant_id AND c.device_id=d.device_id
    WHERE r.tenant_id=? AND r.device_id=? AND r.installation_id=? AND r.environment=? AND r.service_revision=? AND r.state='active'
      AND r.realm_epoch=? AND r.policy_epoch=? AND r.device_epoch=? AND d.policy_epoch=r.device_epoch AND d.state='active'
      AND r.service_id=? AND r.effects_profile=? AND r.not_before<=${CLOCK} AND r.expires_at>${CLOCK}
      AND c.key_id=? AND c.status='active' AND c.realm_epoch=r.realm_epoch AND (c.expires_at IS NULL OR c.expires_at>${CLOCK})
      AND EXISTS(SELECT 1 FROM enrollments e WHERE e.tenant_id=r.tenant_id AND e.device_id=r.device_id AND e.installation_id=r.installation_id
        AND e.environment=r.environment AND e.claim_id=? AND e.key_id=c.key_id AND e.realm_epoch=r.realm_epoch AND e.state='active'))`,
  s.tenant,b.device_id,s.installation,s.environment,b.service_revision,b.realm_epoch,b.policy_epoch,b.device_epoch,b.params.service_id,b.params.effects_profile,b.key_id,b.claim_id);
}
function authority(env,s,row,{approval=true,accepted=false,auth=null}={}) {
  const b=strictJSON(row.intent),args={caseId:row.case_id,deviceId:row.device_id,caseEpoch:b.case_epoch,consentEpoch:b.local_consent_epoch};
  const guards=[caseGuard(env,s,{...args,actor:{issuer:row.requester_issuer,subject:row.requester_subject}}),contextGuard(s,b)];
  if(approval)guards.push(caseGuard(env,s,{...args,actor:{issuer:row.approver_issuer,subject:row.approver_subject},permission:'case.approve'}));
  if(auth){check(b.key_id===auth.key&&b.device_id===auth.device&&b.device_epoch===auth.epoch);guards.push(localConsentGuard(s,auth,{caseId:b.case_id,caseEpoch:b.case_epoch,consentEpoch:b.local_consent_epoch,requestedBy:row.requested_by}));}
  if(accepted)guards.push(where(`EXISTS(SELECT 1 FROM support_restart_acceptances a WHERE a.tenant_id=? AND a.device_id=? AND a.operation_id=? AND a.accept_id=? AND a.key_id=? AND a.claim_id=? AND a.expires_at>${CLOCK})`,s.tenant,row.device_id,row.operation_id,row.accept_id,b.key_id,b.claim_id));
  guards.push(where(`?>${CLOCK}`,row.expires_at));return all(...guards);
}
function plan(b) {return {schema_version:'sdc.support.restart-plan.v1',...pick(b,['product','tenant','installation','device_id','environment','case_id']),type:'service.restart',params:b.params};}
function witness(b,v,now) {return validateRestartPreflight(v,{now,expected:pick(b,['tenant','installation','device_id','environment','case_id']),plan:plan(b)});}
async function publication(row,now) {
  const p=await validateRestartTypedPayload('restart-operation',strictJSON(row.payload),{now}),a=validateRestartApproval(strictJSON(row.approval),{now});
  check(p.payload_hash===row.payload_hash&&p.intent_hash===row.intent_hash&&a.approval_hash===await hashRestartApproval(a)&&a.approval_hash===p.approval_hash&&a.intent_hash===p.intent_hash&&a.approval_id===p.approval_id&&a.approved_by===p.approved_by&&a.approved_by===await actorRef({issuer:row.approver_issuer,subject:row.approver_subject})&&COMMON.every(k=>canonical(a[k])===canonical(p[k])),503,'SUPPORT_APPROVAL_UNAVAILABLE');
  return {payload:p,approval:a};
}
async function requestPrior(repo,s,auth,id,kind,caseId) {
  const row=await repo.one(s.tenant,'SELECT * FROM support_restart_requests WHERE tenant_id=? AND device_id=? AND request_id=?',[auth.device,id]);
  if(row){conflict(row.body_hash===auth.bodyHash&&row.kind===kind&&row.case_id===caseId);check(row.key_id===auth.key);}return row;
}
const requestWrite=(s,auth,id,kind,b,operationId,data)=>[
  'INSERT INTO support_restart_requests(tenant_id,device_id,request_id,case_id,kind,body_hash,operation_id,key_id,claim_id,response,created_at) SELECT ?,?,?,?,?,?,?,?,?,?,$TIME WHERE $COMMIT',
  [s.tenant,auth.device,id,b.case_id,kind,auth.bodyHash,operationId,auth.key,b.claim_id,canonical(data)],
];
const quota=(s,auth,caseId)=>where('(SELECT COUNT(*) FROM support_restart_requests WHERE tenant_id=? AND device_id=? AND case_id=?)<240',s.tenant,auth.device,caseId);
async function savedCommit(repo,s,auth,id,code,g,writes,requestId,kind,b,data,replayGuard=g) {
  try {await commit(repo,s,id,code,g,writes,{auth});return data;}
  catch(error){const prior=await requestPrior(repo,s,auth,requestId,kind,b.case_id);if(!prior)throw error;
    check(prior.claim_id===b.claim_id);await commit(repo,s,crypto.randomUUID(),'reconciled',replayGuard,[],{auth});return strictJSON(prior.response);}
}

export async function registerRestartService(body,env,s,repo,admin,id,now,options={}) {
  exactFields(body,['registration_id','case_id','device_id','service_revision','causal_evidence_supported']);
  check(uuid(body.registration_id)&&uuid(body.case_id)&&uuid(body.device_id)&&positive(body.service_revision)&&typeof body.causal_evidence_supported==='boolean',400,'INVALID_RESTART_REQUEST');
  const guard=caseGuard(env,s,{caseId:body.case_id,deviceId:body.device_id,actor:admin,permission:'case.approve'});
  check(await permitted(repo,guard));
  const requestHash=await adminHash(body,options),by=await actorRef(admin);
  const old=await repo.one(s.tenant,'SELECT * FROM support_restart_registrations WHERE tenant_id=? AND registration_id=?',[body.registration_id]);
  if(old){check(old.device_id===body.device_id&&old.installation_id===s.installation&&old.environment===s.environment);conflict(old.body_hash===requestHash&&old.registered_by===by);await commit(repo,s,id,'registration_read',guard,[],{admin});return {status:200,data:{code:'restart_service_registered',registration:registryView(old)}};}
  const c=await repo.one(s.tenant,`SELECT c.*,v.expires_at AS consent_expires_at FROM support_cases c JOIN support_case_consents v ON v.tenant_id=c.tenant_id AND v.case_id=c.case_id AND v.case_epoch=c.case_epoch WHERE c.tenant_id=? AND c.case_id=? AND v.revoked_at IS NULL`,[body.case_id]);
  check(c);const expires=Math.min(c.expires_at,c.consent_expires_at),g=all(guard,where(`?>$NOW AND NOT EXISTS(SELECT 1 FROM support_restart_registrations WHERE tenant_id=? AND device_id=? AND state='active') AND ?=1+COALESCE((SELECT MAX(service_revision) FROM support_restart_registrations WHERE tenant_id=? AND device_id=?),0)`,expires,s.tenant,body.device_id,body.service_revision,s.tenant,body.device_id));
  await commit(repo,s,id,'service_registered',g,[[`INSERT INTO support_restart_registrations(tenant_id,device_id,service_revision,installation_id,environment,service_id,effects_profile,policy_epoch,device_epoch,realm_epoch,causal_evidence_supported,state,registration_id,body_hash,registered_by,created_at,not_before,expires_at)
    SELECT ?,?,?,?,?,'mcs.standalone','mcs.standalone.restart.v1',?,?,?,?,'active',?,?,?,$TIME,$TIME,? WHERE $COMMIT`,[s.tenant,body.device_id,body.service_revision,s.installation,s.environment,c.policy_epoch,c.device_epoch,c.realm_epoch,body.causal_evidence_supported?1:0,body.registration_id,requestHash,by,expires]]],{admin});
  return {status:201,data:{code:'restart_service_registered',registration:await registration(repo,s,body.device_id,body.service_revision)}};
}
export async function revokeRestartService(body,env,s,repo,admin,id,now,options={}) {
  exactFields(body,['revocation_id','case_id','device_id','service_revision']);check(uuid(body.revocation_id)&&uuid(body.case_id)&&uuid(body.device_id)&&positive(body.service_revision),400,'INVALID_RESTART_REQUEST');
  const guard=caseGuard(env,s,{caseId:body.case_id,deviceId:body.device_id,actor:admin,permission:'case.approve'});check(await permitted(repo,guard));
  const requestHash=await adminHash(body,options),by=await actorRef(admin),row=await repo.one(s.tenant,'SELECT * FROM support_restart_registrations WHERE tenant_id=? AND device_id=? AND service_revision=?',[body.device_id,body.service_revision]);check(row);
  if(row.state==='revoked'){conflict(row.revocation_id===body.revocation_id&&row.revocation_hash===requestHash&&row.revoked_by===by);await commit(repo,s,id,'revocation_read',guard,[],{admin});}
  else await commit(repo,s,id,'service_revoked',all(guard,where("EXISTS(SELECT 1 FROM support_restart_registrations WHERE tenant_id=? AND device_id=? AND service_revision=? AND state='active')",s.tenant,body.device_id,body.service_revision)),[["UPDATE support_restart_registrations SET state='revoked',revocation_id=?,revocation_hash=?,revoked_by=? WHERE tenant_id=? AND device_id=? AND service_revision=? AND $COMMIT",[body.revocation_id,requestHash,by,s.tenant,body.device_id,body.service_revision]]],{admin});
  return {status:200,data:{code:'restart_service_revoked',registration:await registration(repo,s,body.device_id,body.service_revision)}};
}
export async function readRestartRegistration(body,env,s,repo,auth,id,now) {
  exactFields(body,['schema_version','case_id','local_receipt_id']);
  check(body.schema_version==='sdc.support.restart-registration-read.v1'&&uuid(body.case_id)&&uuid(body.local_receipt_id),400,'INVALID_RESTART_REQUEST');
  deviceAuth(env,s,auth);
  const {payload:c,guard:current}=await consentPreviewContext({case_id:body.case_id,preview_id:id},env,s,repo,auth,now);
  const rows=await repo.rows(s.tenant,"SELECT * FROM support_restart_registrations WHERE tenant_id=? AND device_id=? AND installation_id=? AND environment=? AND state='active' LIMIT 2",[auth.device,s.installation,s.environment]);
  check(rows.length===1);const reg=registryView(rows[0]);
  check(reg.not_before<=now&&reg.expires_at>now&&['tenant','installation','device_id','environment','realm_epoch','policy_epoch','device_epoch'].every(k=>reg[k]===c[k]));
  try {validateRestartRegistration(reg,{now});}catch{throw new HttpError(503,'SUPPORT_UNAVAILABLE');}
  const receipt=where(`EXISTS(SELECT 1 FROM support_local_consents WHERE tenant_id=? AND device_id=? AND case_id=? AND local_receipt_id=?
    AND case_epoch=? AND local_consent_epoch=? AND device_epoch=? AND key_id=? AND claim_id=? AND expires_at>${CLOCK})`,
    s.tenant,auth.device,c.case_id,body.local_receipt_id,c.case_epoch,c.local_consent_epoch,c.device_epoch,auth.key,c.claim_id);
  const snapshot=where('EXISTS(SELECT 1 FROM support_restart_registrations WHERE tenant_id=? AND device_id=? AND service_revision=? AND not_before=? AND expires_at=? AND causal_evidence_supported=?)',
    s.tenant,auth.device,reg.service_revision,reg.not_before,reg.expires_at,reg.causal_evidence_supported?1:0);
  const guard=all(current,receipt,contextGuard(s,{...c,service_revision:reg.service_revision,params:reg}),snapshot);check(await permitted(repo,guard));
  const resource='restart-registration:'+auth.device,day="date($NOW/1000,'unixepoch')";
  const limit=where(`COALESCE((SELECT count FROM admission_usage WHERE tenant_id=? AND resource=? AND bucket=${day}),0)<60`,s.tenant,resource);
  // A fresh read rechecks authority and consumes its own budget; it issues no operation or consent receipt.
  await commit(repo,s,id,'registration_read',all(guard,limit),[
    [`INSERT INTO admission_usage(tenant_id,resource,bucket,count) SELECT ?,?,date($TIME/1000,'unixepoch'),1 WHERE $COMMIT
      ON CONFLICT(tenant_id,resource,bucket) DO UPDATE SET count=count+1`,[s.tenant,resource]],
  ],{auth});
  return {schema_version:'sdc.support.restart-registration-response.v1',case_id:c.case_id,local_receipt_id:body.local_receipt_id,registration:reg};
}
export async function recordRestartInspection(body,env,s,repo,auth,id,now) {
  body=validateRestartControl('inspection',body,{now:body.preflight?.observed_at??now});deviceAuth(env,s,auth);
  const {payload:c,guard:current}=await consentPreviewContext({case_id:body.case_id,preview_id:body.inspection_id},env,s,repo,auth,now);
  const reg=await registration(repo,s,auth.device,body.service_revision);validateRestartRegistration(reg,{now});
  const b={...pick(c,COMMON),service_revision:body.service_revision,params:{service_id:'mcs.standalone',effects_profile:'mcs.standalone.restart.v1',expected_runtime_generation:body.preflight.runtime_generation},capability_revision:'sdc-support-restart-capabilities-v1',consent_revision:'sdc-support-restart-consent-v1'};
  const guard=all(current,contextGuard(s,b),localConsentGuard(s,auth,{caseId:b.case_id,caseEpoch:b.case_epoch,consentEpoch:b.local_consent_epoch}));
  const saved=()=>repo.one(s.tenant,'SELECT * FROM support_restart_inspections WHERE tenant_id=? AND device_id=? AND inspection_id=?',[auth.device,body.inspection_id]);
  const prior=await saved();if(prior){conflict(prior.body_hash===auth.bodyHash);check(prior.key_id===auth.key&&prior.claim_id===b.claim_id&&prior.context===canonical(b));await commit(repo,s,id,'inspection_read',all(guard,where('?>$NOW',prior.expires_at)),[],{auth});return {schema_version:VERSION,inspection_id:body.inspection_id,state:'recorded',expires_at:prior.expires_at,registration:reg};}
  witness(b,body.preflight,now);
  const expires=Math.min(c.consent_expires_at,reg.expires_at);
  await commit(repo,s,id,'inspection_recorded',all(guard,where(`?>$NOW AND ?<$NOW+1000 AND $NOW+999<=? AND (SELECT COUNT(*) FROM support_restart_inspections WHERE tenant_id=? AND device_id=? AND case_id=?)<60`,expires,body.preflight.observed_at,body.preflight.observed_at+15000,s.tenant,auth.device,b.case_id)),[[`INSERT INTO support_restart_inspections(tenant_id,device_id,inspection_id,case_id,installation_id,environment,key_id,claim_id,service_revision,local_planning_consent_id,body_hash,context,preflight,created_at,expires_at)
    SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,$TIME,? WHERE $COMMIT`,[s.tenant,auth.device,body.inspection_id,b.case_id,s.installation,s.environment,auth.key,b.claim_id,body.service_revision,body.local_planning_consent_id,auth.bodyHash,canonical(b),canonical(body.preflight),expires]]],{auth});
  return {schema_version:VERSION,inspection_id:body.inspection_id,state:'recorded',expires_at:expires,registration:reg};
}
export async function proposeRestart(body,env,s,repo,admin,id,now,options={}) {
  exactFields(body,['operation_id','inspection_id']);check(uuid(body.operation_id)&&uuid(body.inspection_id),400,'INVALID_RESTART_REQUEST');
  const ins=await repo.one(s.tenant,'SELECT * FROM support_restart_inspections WHERE tenant_id=? AND inspection_id=? AND installation_id=? AND environment=?',[body.inspection_id,s.installation,s.environment]);check(ins);
  const b=strictJSON(ins.context),g=all(caseGuard(env,s,{caseId:ins.case_id,deviceId:ins.device_id,actor:admin,caseEpoch:b.case_epoch,consentEpoch:b.local_consent_epoch}),contextGuard(s,b),where('?>$NOW',ins.expires_at));check(await permitted(repo,g));
  const requestHash=await adminHash(body,options),by=await actorRef(admin),prior=await repo.one(s.tenant,'SELECT * FROM support_restart_operations WHERE tenant_id=? AND operation_id=?',[body.operation_id]);
  if(prior){check(prior.case_id===ins.case_id&&prior.device_id===ins.device_id&&prior.installation_id===s.installation&&prior.environment===s.environment);conflict(prior.request_hash===requestHash&&prior.requested_by===by);await commit(repo,s,id,'proposal_read',g,[],{admin});return {status:200,data:metadata(prior)};}
  const c=await repo.one(s.tenant,'SELECT purpose_code FROM support_cases WHERE tenant_id=? AND case_id=?',[ins.case_id]),issued=Math.floor(now/1000)*1000,expires=Math.min(ins.expires_at,issued+1800000);
  const intent={schema_version:'sdc.support.restart-intent.v1',...b,operation_id:body.operation_id,type:'service.restart',purpose_code:c.purpose_code,requested_by:by,inspection_id:ins.inspection_id,inspection_hash:ins.body_hash,completion_timeout_ms:900000,issued_at:issued,not_before:issued,expires_at:expires},intentHash=await hashRestartIntent(intent);
  const guard=all(g,where(`?>$NOW AND NOT EXISTS(SELECT 1 FROM support_operations WHERE tenant_id=? AND device_id=? AND state IN ${UNRESOLVED}) AND NOT EXISTS(SELECT 1 FROM support_restart_operations WHERE tenant_id=? AND device_id=? AND state IN ${UNRESOLVED}) AND NOT EXISTS(SELECT 1 FROM support_config_operations WHERE tenant_id=? AND device_id=? AND slot_held=1) AND NOT EXISTS(SELECT 1 FROM support_config_integrity_holds WHERE tenant_id=? AND device_id=?) AND (SELECT COUNT(*) FROM support_operations WHERE tenant_id=? AND case_id=?)+(SELECT COUNT(*) FROM support_restart_operations WHERE tenant_id=? AND case_id=?)+(SELECT COUNT(*) FROM support_config_operations WHERE tenant_id=? AND case_id=?)<20`,expires,s.tenant,ins.device_id,s.tenant,ins.device_id,s.tenant,ins.device_id,s.tenant,ins.device_id,s.tenant,ins.case_id,s.tenant,ins.case_id,s.tenant,ins.case_id),await releaseApplySlot(repo,s,ins.device_id,ins.case_id),await autoUnresolvedSlot(repo,s,ins.device_id));
  await commit(repo,s,id,'proposed',guard,[[`INSERT INTO support_restart_operations(tenant_id,operation_id,case_id,installation_id,environment,device_id,inspection_id,request_hash,requested_by,requester_issuer,requester_subject,intent,intent_hash,created_at,expires_at,updated_at,state)
    SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,$TIME,?,$TIME,'proposed' WHERE $COMMIT`,[s.tenant,body.operation_id,ins.case_id,s.installation,s.environment,ins.device_id,ins.inspection_id,requestHash,by,admin.issuer,admin.subject,canonical(intent),intentHash,expires]]],{admin});
  return {status:201,data:metadata(await operation(repo,s,body.operation_id))};
}
export async function approveRestart(body,env,s,repo,admin,id,now,options={}) {
  exactFields(body,['operation_id','approval_id','intent_hash']);check(uuid(body.operation_id)&&uuid(body.approval_id)&&hash(body.intent_hash),400,'INVALID_RESTART_REQUEST');
  const row=await operation(repo,s,body.operation_id),b=strictJSON(row.intent),g=all(authority(env,s,row,{approval:false}),caseGuard(env,s,{caseId:row.case_id,deviceId:row.device_id,actor:admin,permission:'case.approve',caseEpoch:b.case_epoch,consentEpoch:b.local_consent_epoch}));check(await permitted(repo,g));
  const requestHash=await adminHash(body,options),by=await actorRef(admin);conflict(body.intent_hash===row.intent_hash);
  if(row.approval_id){conflict(row.approval_id===body.approval_id&&row.approval_request_hash===requestHash&&row.approver_issuer===admin.issuer&&row.approver_subject===admin.subject);await commit(repo,s,id,'approval_read',g,[],{admin});return {status:200,data:metadata(row)};}
  const issued=Math.floor(now/1000)*1000,a={schema_version:'sdc.support.restart-approval.v1',...pick(b,COMMON),approval_id:body.approval_id,intent_hash:row.intent_hash,approved_by:by,approval_kind:'individual',issued_at:issued,not_before:issued,expires_at:row.expires_at};a.approval_hash=await hashRestartApproval(a);
  await commit(repo,s,id,'approved',all(g,where("EXISTS(SELECT 1 FROM support_restart_operations WHERE tenant_id=? AND operation_id=? AND state='proposed' AND approval_id IS NULL)",s.tenant,row.operation_id)),[["UPDATE support_restart_operations SET state='approved',approval_id=?,approval_request_hash=?,approval_hash=?,approval=?,approver_issuer=?,approver_subject=?,change_consent_id=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT",[a.approval_id,requestHash,a.approval_hash,canonical(a),admin.issuer,admin.subject,crypto.randomUUID(),s.tenant,row.operation_id]]],{admin});
  return {status:200,data:metadata(await operation(repo,s,row.operation_id))};
}

export async function previewRestart(body,env,s,repo,auth,id,now,signing) {
  body=validateRestartControl('preview',body,{now});deviceAuth(env,s,auth);
  const row=await operation(repo,s,body.operation_id,auth.device),b=strictJSON(row.intent);check(row.approval!==null);
  const guard=authority(env,s,row,{auth}),reg=await registration(repo,s,auth.device,b.service_revision);
  const saved=()=>repo.one(s.tenant,'SELECT * FROM support_restart_previews WHERE tenant_id=? AND device_id=? AND preview_id=?',[auth.device,body.preview_id]);
  const replay=async(prior,commitId)=>{
    conflict(prior.body_hash===auth.bodyHash&&prior.operation_id===row.operation_id);check(prior.key_id===auth.key&&prior.claim_id===b.claim_id);
    const data=strictJSON(prior.response),payload=await verifyRestartEnvelope(data.preview,{...signing,purpose:'restart-consent-preview',now:repo.now(),expected:pick(b,RESTART_EXPECTED_FIELDS)});
    check(canonical(payload)===prior.payload&&canonical(data.registration)===canonical(reg));
    await commit(repo,s,commitId,'preview_read',all(guard,where('?>$NOW',prior.expires_at)),[],{auth});return data;
  };
  const prior=await saved();if(prior)return replay(prior,id);
  check(row.state==='approved'&&row.accept_id===null,409,'SUPPORT_STATE_CONFLICT');
  const approval=validateRestartApproval(strictJSON(row.approval),{now}),issued=Math.floor(now/1000)*1000;
  const p={schema_version:'sdc.support.restart-consent-preview.v1',...pick(b,COMMON),operation_id:row.operation_id,preview_id:body.preview_id,intent:b,approval,intent_hash:row.intent_hash,change_consent_id:row.change_consent_id,
    change_binding_hash:'0'.repeat(64),issued_at:issued,not_before:issued,expires_at:Math.min(issued+300000,row.expires_at,approval.expires_at,reg.expires_at)};
  p.change_binding_hash=await hashRestartChangeBinding(p);const payloadHash=await hashRestartPreview(p),envelope=await signRestartPayload(p,{...signing,purpose:'restart-consent-preview',now});
  const data={schema_version:VERSION,preview_id:body.preview_id,preview:envelope,registration:reg};
  try {await commit(repo,s,id,'previewed',all(guard,where(`?>$NOW AND EXISTS(SELECT 1 FROM support_restart_operations WHERE tenant_id=? AND operation_id=? AND state='approved' AND accept_id IS NULL) AND (SELECT COUNT(*) FROM support_restart_previews WHERE tenant_id=? AND device_id=? AND case_id=?)<60`,p.expires_at,s.tenant,row.operation_id,s.tenant,auth.device,row.case_id)),[[`INSERT INTO support_restart_previews(tenant_id,device_id,preview_id,operation_id,case_id,key_id,claim_id,body_hash,binding_hash,payload_hash,payload,response,created_at,expires_at)
      SELECT ?,?,?,?,?,?,?,?,?,?,?,?,$TIME,? WHERE $COMMIT`,[s.tenant,auth.device,body.preview_id,row.operation_id,row.case_id,auth.key,b.claim_id,auth.bodyHash,p.change_binding_hash,payloadHash,canonical(p),canonical(data),p.expires_at]]],{auth});return data;}
  catch(error){const prior=await saved();if(!prior)throw error;return replay(prior,crypto.randomUUID());}
}
export async function acceptRestart(body,env,s,repo,auth,id,now,signing) {
  body=validateRestartControl('accept',body,{now});deviceAuth(env,s,auth);
  const saved=()=>repo.one(s.tenant,'SELECT * FROM support_restart_acceptances WHERE tenant_id=? AND device_id=? AND accept_id=?',[auth.device,body.accept_id]);
  const prior=await saved();if(prior)conflict(prior.body_hash===auth.bodyHash);
  const preview=await repo.one(s.tenant,'SELECT * FROM support_restart_previews WHERE tenant_id=? AND device_id=? AND preview_id=?',[auth.device,body.preview_id]);check(preview&&preview.key_id===auth.key);
  const row=await operation(repo,s,preview.operation_id,auth.device),b=strictJSON(row.intent),guard=authority(env,s,row,{auth});
  const p=await verifyRestartEnvelope(strictJSON(preview.response).preview,{...signing,purpose:'restart-consent-preview',now,allowExpired:Boolean(prior),expected:pick(b,RESTART_EXPECTED_FIELDS)});
  check(canonical(p)===preview.payload&&preview.claim_id===b.claim_id);conflict(body.change_consent_id===row.change_consent_id&&body.change_binding_hash===preview.binding_hash&&body.preview_payload_hash===preview.payload_hash);
  const replay=async(old,commitId)=>{conflict(old.body_hash===auth.bodyHash&&old.operation_id===row.operation_id);check(old.key_id===auth.key&&old.claim_id===b.claim_id);
    await commit(repo,s,commitId,'acceptance_read',all(guard,where('?>$NOW',old.expires_at)),[],{auth});return validateRestartAcceptance(strictJSON(old.response),{now:repo.now()});};
  if(prior)return replay(prior,id);
  const op={...b,schema_version:'sdc.support.restart-operation.v1',intent_hash:row.intent_hash,approval_id:row.approval_id,approval_hash:row.approval_hash,approved_by:p.approval.approved_by,
    change_consent_id:body.change_consent_id,change_binding_hash:body.change_binding_hash,local_change_receipt_id:body.local_change_receipt_id,change_accept_id:body.accept_id,preview_id:body.preview_id,preview_payload_hash:body.preview_payload_hash,local_change_receipt_hash:body.local_change_receipt_hash};
  op.payload_hash=await hashRestartPayload(op);const reg=await registration(repo,s,auth.device,b.service_revision),expires=Math.min(row.expires_at,p.approval.expires_at,reg.expires_at);
  const data={schema_version:'sdc.support.restart-acceptance.v1',...pick(body,['accept_id','preview_id','change_consent_id','change_binding_hash','local_change_receipt_id','preview_payload_hash','local_change_receipt_hash']),operation_id:row.operation_id,state:'accepted',accepted_at:now,expires_at:expires};
  // Preserve the trusted server's subsecond timestamp within the DB commit second; never use a client timestamp.
  const acceptedSnapshot=repo.now();
  try {await commit(repo,s,id,'accepted',all(guard,where(`?<$NOW+1000 AND MAX($NOW,?)<? AND MAX($NOW,?)<? AND EXISTS(SELECT 1 FROM support_restart_operations WHERE tenant_id=? AND operation_id=? AND state='approved' AND accept_id IS NULL)`,acceptedSnapshot,acceptedSnapshot,preview.expires_at,acceptedSnapshot,expires,s.tenant,row.operation_id)),[
    [`INSERT INTO support_restart_acceptances(tenant_id,device_id,accept_id,operation_id,preview_id,case_id,key_id,claim_id,local_receipt_id,local_receipt_hash,preview_payload_hash,body_hash,binding_hash,response,created_at,expires_at)
      SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,json_set(?,'$.accepted_at',MAX($TIME,?)),$TIME,? WHERE $COMMIT`,[s.tenant,auth.device,body.accept_id,row.operation_id,body.preview_id,row.case_id,auth.key,b.claim_id,body.local_change_receipt_id,body.local_change_receipt_hash,body.preview_payload_hash,auth.bodyHash,body.change_binding_hash,canonical(data),acceptedSnapshot,expires]],
    ['UPDATE support_restart_operations SET accept_id=?,payload=?,payload_hash=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT',[body.accept_id,canonical(op),op.payload_hash,s.tenant,row.operation_id]],
  ],{auth});return validateRestartAcceptance(strictJSON((await saved()).response),{now:repo.now()});}
  catch(error){const old=await saved();if(!old)throw error;return replay(old,crypto.randomUUID());}
}
export async function pollRestarts(body,env,s,repo,auth,id,now,signing) {
  body=validateRestartControl('poll',body,{now});deviceAuth(env,s,auth);
  const prior=await requestPrior(repo,s,auth,body.poll_id,'poll',body.case_id);
  const {payload:c,guard:current}=await consentPreviewContext({case_id:body.case_id,preview_id:body.poll_id},env,s,repo,auth,now);
  const local=localConsentGuard(s,auth,{caseId:c.case_id,caseEpoch:c.case_epoch,consentEpoch:c.local_consent_epoch});
  const row=prior?(prior.operation_id?await operation(repo,s,prior.operation_id,auth.device):null):await repo.one(s.tenant,`SELECT * FROM support_restart_operations WHERE tenant_id=? AND device_id=? AND case_id=? AND installation_id=? AND environment=? AND state IN ('approved','queued') AND accept_id IS NOT NULL ORDER BY created_at,operation_id LIMIT 1`,[auth.device,body.case_id,s.installation,s.environment]);
  const guard=all(current,local,...(row?[authority(env,s,row,{auth,accepted:true})]:[]));
  let data={schema_version:VERSION,operation:null,approval:null,acceptance:null,registration:null},writes=[];
  if(row) {
    const {payload,approval}=await publication(row,now),accept=await repo.one(s.tenant,'SELECT response FROM support_restart_acceptances WHERE tenant_id=? AND operation_id=? AND accept_id=?',[row.operation_id,row.accept_id]);check(accept);
    const envelope=row.envelope?strictJSON(row.envelope):await signRestartPayload(payload,{...signing,purpose:'restart-operation',now});
    data={schema_version:VERSION,operation:envelope,approval,acceptance:validateRestartAcceptance(strictJSON(accept.response),{now}),registration:await registration(repo,s,auth.device,payload.service_revision)};
    if(!prior&&row.state==='approved')writes.push(["UPDATE support_restart_operations SET state='queued',envelope=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT",[canonical(envelope),s.tenant,row.operation_id]]);
  }
  if(prior){check(prior.claim_id===c.claim_id);conflict(canonical(strictJSON(prior.response))===canonical(data));await commit(repo,s,id,'poll_read',guard,[],{auth});return data;}
  writes.push(requestWrite(s,auth,body.poll_id,'poll',c,row?.operation_id??null,data));
  const publicationGuard=row?where('EXISTS(SELECT 1 FROM support_restart_operations WHERE tenant_id=? AND operation_id=? AND state=? AND envelope IS ? AND accept_id=?)',s.tenant,row.operation_id,row.state,row.envelope,row.accept_id):where('1=1');
  return savedCommit(repo,s,auth,id,'polled',all(guard,publicationGuard,quota(s,auth,c.case_id)),writes,body.poll_id,'poll',c,data,guard);
}
export async function admitRestart(body,env,s,repo,auth,id,now) {
  body=validateRestartControl('admit',body,{now});deviceAuth(env,s,auth);
  const row=await operation(repo,s,body.operation_id,auth.device),b=strictJSON(row.intent),guard=authority(env,s,row,{auth,accepted:true});
  conflict(row.payload_hash===body.payload_hash);const prior=await requestPrior(repo,s,auth,body.admission_id,'admit',row.case_id);
  const binding=where('EXISTS(SELECT 1 FROM support_restart_operations WHERE tenant_id=? AND operation_id=? AND receipt_id=? AND admission_id=? AND owner_generation=? AND payload_hash=?)',s.tenant,row.operation_id,body.receipt_id,body.admission_id,body.owner_generation,body.payload_hash);
  if(prior){check(prior.claim_id===b.claim_id);await commit(repo,s,id,'admission_read',all(guard,binding),[],{auth});return strictJSON(prior.response);}
  const data={schema_version:VERSION,operation_id:row.operation_id,receipt_id:body.receipt_id,state:'locally_admitted'};
  return savedCommit(repo,s,auth,id,'admitted',all(guard,quota(s,auth,row.case_id),where("EXISTS(SELECT 1 FROM support_restart_operations WHERE tenant_id=? AND operation_id=? AND state='queued' AND receipt_id IS NULL AND envelope IS NOT NULL)",s.tenant,row.operation_id),await autoUnresolvedSlot(repo,s,auth.device)),[
    ["UPDATE support_restart_operations SET state='locally_admitted',receipt_id=?,admission_id=?,owner_generation=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT",[body.receipt_id,body.admission_id,body.owner_generation,s.tenant,row.operation_id]],
    requestWrite(s,auth,body.admission_id,'admit',b,row.operation_id,data),
  ],body.admission_id,'admit',b,data,all(guard,binding));
}

export async function grantRestart(body,env,s,repo,auth,id,now,signing) {
  // A replay reconciles the saved grant; only a new grant needs a newly observed owner witness.
  body=validateRestartControl('grant',body,{now:body.preflight?.observed_at??now});deviceAuth(env,s,auth);
  const row=await operation(repo,s,body.operation_id,auth.device),b=strictJSON(row.intent),guard=authority(env,s,row,{auth,accepted:true});
  conflict(row.payload_hash===body.payload_hash&&row.receipt_id===body.receipt_id&&row.admission_id===body.admission_id);
  const prior=await requestPrior(repo,s,auth,body.grant_request_id,'grant',row.case_id),reg=await registration(repo,s,auth.device,b.service_revision);
  const accepted=await repo.one(s.tenant,'SELECT response FROM support_restart_acceptances WHERE tenant_id=? AND operation_id=? AND accept_id=?',[row.operation_id,row.accept_id]);check(accepted);
  const ack=validateRestartAcceptance(strictJSON(accepted.response),{now}),window=grantWindow(env,s,row,'support_restart_operations');
  const w={sql:`SELECT MIN((${window.sql}),?,?,?,COALESCE((SELECT expires_at FROM device_credentials WHERE tenant_id=? AND device_id=? AND key_id=?),9007199254740991))`,args:[...window.args,reg.expires_at,ack.expires_at,ack.accepted_at+900000,s.tenant,auth.device,auth.key]};
  const deadline=Object.values(await repo.db.prepare(w.sql).bind(...w.args).first()??{})[0]??0;
  const replayGuard=all(guard,where(`EXISTS(SELECT 1 FROM support_restart_operations WHERE tenant_id=? AND operation_id=? AND grant_request_id=? AND grant_expires_at>$NOW+999 AND grant_expires_at<=(${w.sql}))`,s.tenant,row.operation_id,body.grant_request_id,...w.args));
  if(prior){check(prior.claim_id===b.claim_id);await commit(repo,s,id,'grant_read',replayGuard,[],{auth});return strictJSON(prior.response);}
  conflict(row.state==='locally_admitted'&&row.grant_id===null);witness(b,body.preflight,now);
  const {payload:p}=await publication(row,now),issued=now,expires=Math.min(issued+30000,deadline);
  check(expires>repo.now(),409,'SUPPORT_RESTART_EXPIRED');
  const grant={schema_version:'sdc.support.restart-execution-grant.v1',...pick(p,[...COMMON,'operation_id','intent_hash','payload_hash','approval_hash','change_consent_id','change_binding_hash','local_change_receipt_id','change_accept_id','preview_id','preview_payload_hash','local_change_receipt_hash']),grant_id:crypto.randomUUID(),grant_request_id:body.grant_request_id,receipt_id:body.receipt_id,admission_id:body.admission_id,owner_generation:row.owner_generation,issued_at:issued,not_before:issued,expires_at:expires};
  const envelope=await signRestartPayload(grant,{...signing,purpose:'restart-execution-grant',now}),data={schema_version:VERSION,grant:envelope};
  return savedCommit(repo,s,auth,id,'grant_consumed',all(guard,quota(s,auth,row.case_id),where('NOT EXISTS(SELECT 1 FROM support_config_integrity_holds WHERE tenant_id=? AND device_id=?)',s.tenant,auth.device),where(`?>$NOW+999 AND ?<$NOW+1000 AND ?<=(${w.sql}) AND ?<$NOW+1000 AND $NOW+999<=? AND EXISTS(SELECT 1 FROM support_restart_operations WHERE tenant_id=? AND operation_id=? AND state='locally_admitted' AND grant_id IS NULL AND receipt_id=? AND admission_id=?)`,expires,issued,expires,...w.args,body.preflight.observed_at,body.preflight.observed_at+15000,s.tenant,row.operation_id,body.receipt_id,body.admission_id),await autoUnresolvedSlot(repo,s,auth.device)),[
    ["UPDATE support_restart_operations SET state='grant_consumed',grant_request_id=?,grant_id=?,grant_envelope=?,grant_expires_at=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT",[body.grant_request_id,grant.grant_id,canonical(envelope),expires,s.tenant,row.operation_id]],
    requestWrite(s,auth,body.grant_request_id,'grant',b,row.operation_id,data),
  ],body.grant_request_id,'grant',b,data,replayGuard);
}
function receiptGuard(s,auth,row,body) {
  const b=strictJSON(row.intent);check(b.key_id===auth.key&&b.device_epoch===auth.epoch);
  return where(`EXISTS(SELECT 1 FROM support_restart_operations o WHERE o.tenant_id=? AND o.operation_id=? AND o.device_id=? AND o.installation_id=? AND o.environment=? AND o.payload_hash=? AND o.receipt_id=?
    AND json_extract(o.intent,'$.key_id')=? AND json_extract(o.intent,'$.claim_id')=? AND json_extract(o.intent,'$.realm_epoch')=?
    AND EXISTS(SELECT 1 FROM enrollments e WHERE e.tenant_id=o.tenant_id AND e.device_id=o.device_id AND e.key_id=? AND e.claim_id=? AND e.installation_id=o.installation_id AND e.environment=o.environment AND e.realm_epoch=? AND e.state='active'))`,
  s.tenant,row.operation_id,auth.device,s.installation,s.environment,body.payload_hash,body.receipt_id,auth.key,b.claim_id,b.realm_epoch,auth.key,b.claim_id,b.realm_epoch);
}
function storedGrant(row) {
  const envelope=strictJSON(row.grant_envelope);
  try{return strictJSON(new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(atob(envelope.payload.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0))));}
  catch{throw new HttpError(503,'SUPPORT_RECEIPT_UNAVAILABLE');}
}
export async function reportRestart(body,env,s,repo,auth,id,now) {
  body=validateRestartControl('report',body,{now});deviceAuth(env,s,auth);
  const row=await operation(repo,s,body.operation_id,auth.device),b=strictJSON(row.intent);conflict(row.grant_id!==null&&row.payload_hash===body.payload_hash&&row.receipt_id===body.receipt_id);
  const binding=receiptGuard(s,auth,row,body),prior=await requestPrior(repo,s,auth,body.report_id,'report',row.case_id);
  const consumed=all(binding,where('EXISTS(SELECT 1 FROM support_restart_operations WHERE tenant_id=? AND operation_id=? AND grant_id IS NOT NULL)',s.tenant,row.operation_id));
  if(prior){check(prior.claim_id===b.claim_id);await commit(repo,s,id,'report_read',consumed,[],{auth});return strictJSON(prior.response);}
  check(body.observed_at>=row.created_at,409,'SUPPORT_STATE_CONFLICT');
  const current=authority(env,s,row,{auth,accepted:true}),active=await permitted(repo,current);
  if(!active)check(body.state==='unknown'&&body.result===null);
  if(body.state==='failed')check(body.result!==null,400,'RESTART_CAUSAL_RESULT_REQUIRED');
  if(body.result!==null) {
    const reg=await registration(repo,s,auth.device,b.service_revision),grant=storedGrant(row);
    await validateRestartOutcome(body.result,{operation:strictJSON(row.payload),grant,registration:reg,admission:pick(row,['receipt_id','admission_id','owner_generation']),now});
    if(body.state==='failed')check(body.result.error_code==='READINESS_FAILED'&&body.result.readiness==='not_ready'&&
      ['start_receipt_id','started_at','drain_completed_at','old_owner_exit_at','handoff_receipt_id','handoff_parent_receipt_id','successor_runtime_generation','supervisor_launch_id','successor_launch_id','ready_observed_at'].every(k=>body.result[k]!==null)&&
      reg.causal_evidence_supported&&reg.state==='active'&&reg.not_before<=now&&now<reg.expires_at&&grant.not_before<=body.result.started_at&&body.result.started_at<grant.expires_at,400,'RESTART_CAUSAL_RESULT_REQUIRED');
    if(body.state==='running')check(body.result.error_code==='IN_PROGRESS',400,'INVALID_RESTART_RESULT');
  }
  const content=active?current:where('1=1'),guard=all(consumed,content,quota(s,auth,row.case_id),where(`EXISTS(SELECT 1 FROM support_restart_operations WHERE tenant_id=? AND operation_id=? AND state IN ('grant_consumed','running','unknown') AND state_revision<? AND (state!='unknown' OR ?!='running'))`,s.tenant,row.operation_id,body.state_revision,body.state));
  const data={schema_version:VERSION,operation_id:row.operation_id,receipt_id:row.receipt_id,state:body.state,state_revision:body.state_revision},writes=[
    ['UPDATE support_restart_operations SET state=?,state_revision=?,observed_at=MAX(COALESCE(observed_at,0),?),updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT',[body.state,body.state_revision,body.observed_at,s.tenant,row.operation_id]],
    requestWrite(s,auth,body.report_id,'report',b,row.operation_id,data),
  ];
  if(body.result!==null)writes.push([`INSERT INTO support_restart_results(tenant_id,operation_id,case_id,device_id,result_hash,result,state_revision,created_at,expires_at)
    SELECT ?,?,?,?,?,?,?,$TIME,$TIME+${7*DAY} WHERE $COMMIT ON CONFLICT(tenant_id,operation_id) DO UPDATE SET result_hash=excluded.result_hash,result=excluded.result,state_revision=excluded.state_revision`,[s.tenant,row.operation_id,row.case_id,auth.device,await digest(canonical(body.result)),canonical(body.result),body.state_revision]]);
  return savedCommit(repo,s,auth,id,'reported',guard,writes,body.report_id,'report',b,data,consumed);
}
export async function statusRestart(body,env,s,repo,auth,id,now) {
  body=validateRestartControl('status',body,{now});deviceAuth(env,s,auth);
  const row=await operation(repo,s,body.operation_id,auth.device),b=strictJSON(row.intent),binding=receiptGuard(s,auth,row,body);
  const ack=canonical({schema_version:VERSION,operation_id:body.operation_id,receipt_id:body.receipt_id,state:'locally_admitted'});
  const known=where(`EXISTS(SELECT 1 FROM support_restart_operations o WHERE o.tenant_id=? AND o.operation_id=? AND (o.grant_id IS NOT NULL OR
    (o.grant_id IS NULL AND o.state IN ('locally_admitted','canceled','expired') AND o.state_revision=0 AND o.admission_id IS NOT NULL
      AND EXISTS(SELECT 1 FROM support_restart_requests a WHERE a.tenant_id=o.tenant_id AND a.device_id=o.device_id AND a.operation_id=o.operation_id AND a.case_id=o.case_id AND a.kind='admit' AND a.request_id=o.admission_id AND a.key_id=? AND a.claim_id=? AND a.response=?)
      AND NOT EXISTS(SELECT 1 FROM support_restart_requests r WHERE r.tenant_id=o.tenant_id AND r.operation_id=o.operation_id AND r.kind='report'))))`,s.tenant,row.operation_id,auth.key,b.claim_id,ack);
  const guard=packed(all(binding,known));
  const read=()=>repo.db.prepare(`SELECT o.state,o.state_revision,r.body_hash,r.response FROM support_restart_operations o
    JOIN devices d ON d.tenant_id=o.tenant_id AND d.device_id=o.device_id JOIN device_credentials c ON c.tenant_id=d.tenant_id AND c.device_id=d.device_id
    LEFT JOIN support_restart_requests r ON r.tenant_id=o.tenant_id AND r.operation_id=o.operation_id AND r.device_id=o.device_id AND r.case_id=o.case_id AND r.kind='report' AND r.request_id=? AND r.key_id=? AND r.claim_id=?
    WHERE o.tenant_id=? AND o.operation_id=? AND (${guard.sql}) AND c.key_id=? AND d.policy_epoch=? AND c.ciphertext=? AND ${auth.allowed} AND (${auth.realmGuard.sql}) AND (c.expires_at IS NULL OR c.expires_at>${CLOCK}) AND ABS(${CLOCK}-?)<=300000
    AND NOT EXISTS(SELECT 1 FROM nonces n WHERE n.tenant_id=o.tenant_id AND n.device_id=o.device_id AND n.nonce=? AND n.expires_at>${CLOCK} AND n.request_hash!=?)`)
    .bind(body.report_id,auth.key,b.claim_id,s.tenant,row.operation_id,...guard.args,auth.key,auth.epoch,auth.credential.ciphertext,...auth.allowedArgs,...auth.realmGuard.args,auth.signedAt,auth.nonce,auth.requestHash).first();
  check(await read());await commit(repo,s,id,'receipt_read',all(binding,known),[],{auth});const current=await read();check(current);
  let report=null;if(current.response!==null){const saved=strictJSON(current.response);exactFields(saved,['schema_version','operation_id','receipt_id','state','state_revision']);check(saved.schema_version===VERSION&&saved.operation_id===body.operation_id&&saved.receipt_id===body.receipt_id&&positive(saved.state_revision)&&['running','unknown','succeeded','failed'].includes(saved.state)&&hash(current.body_hash),503,'SUPPORT_RECEIPT_UNAVAILABLE');report={body_hash:current.body_hash,state:saved.state,state_revision:saved.state_revision};}
  return {schema_version:VERSION,operation_id:body.operation_id,receipt_id:body.receipt_id,report_id:body.report_id,report,operation:{state:current.state,state_revision:current.state_revision}};
}
export async function readRestarts(body,env,s,repo,admin) {
  exactFields(body,['case_id','device_id']);check(uuid(body.case_id)&&uuid(body.device_id),400,'INVALID_RESTART_REQUEST');
  const guard=caseGuard(env,s,{caseId:body.case_id,deviceId:body.device_id,actor:admin,permission:'case.read'});check(await permitted(repo,guard));
  const rows=await repo.rows(s.tenant,`SELECT * FROM support_restart_operations WHERE tenant_id=? AND case_id=? AND device_id=? AND (${guard.sql}) ORDER BY created_at DESC,operation_id LIMIT 20`,[body.case_id,body.device_id,...guard.args]);
  return {status:200,data:{code:'restart_operations',operations:rows.map(metadata)}};
}
