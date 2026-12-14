import { HttpError, readJSON, strictJSON, digest, exactFields } from '../../src/security.js';
import { FleetRepository } from '../repository.js';
import { boundary, scope, response, verifyDevice } from '../crypto.js';
import { resolveDeviceScope } from '../tenancy.js';
import { canonical, actorRef } from './contracts.js';
import { caseGuard } from './cases.js';
import { consentPreviewContext } from './preview.js';
import { localConsentGuard } from './consent.js';
import { provisionDeviceGuard } from '../provision.js';
import { grantWindow, releaseApplySlot, autoUnresolvedSlot } from './operations.js';
import { CONFIG_EXPECTED_FIELDS, CONFIG_LIMITS, validateConfigAdmin, validateConfigControl, validateConfigIntent, validateConfigApproval, validateConfigConsentPreview, validateConfigLocalChangeReceipt, validateConfigAcceptance, validateConfigAdmission, validateConfigAuthorizationChain, validateConfigOutcome, configSlotHeld, hashConfigIntent, hashConfigApproval, hashConfigPayload, hashConfigPreview, hashConfigLocalChangeReceipt, hashConfigAcceptance, hashConfigAdmission, hashConfigGrant, hashConfigOutcome } from './config-wire.js';
import { signConfigPayload } from './config-signatures.js';
import { NOW, check, conflict, one, rows, where, all, packed, permitted, configPolicy, configPolicyGuard, configRealmGuard, noConfigIntegrityHold, configRegistration, configSigning, configCurrentGuard, configAdminGuard, configDeviceAuth, configMetadataGuard, resolveConfigMetadataScope, configCommit } from './config-state.js';
import { transferPolicy, policyGuard as transferPolicyGuard, transferCurrentGuard, transferDescriptor, transferAdminGuard } from './transfer-state.js';
import { readVerified } from './transfer-store.js';
import { validateTransferPayload } from './transfer-payloads.js';
import { reportPlatformFailure } from '../diagnostics/platform-logs.js';

export { configureConfigAuthority } from './config-state.js';
const DEVICE='/v2/support/configurations/',ADMIN='/admin/v1/support/configurations/operations/';
const PUBLIC_ERRORS=new Set(['SUPPORT_INVALID_CONFIG_CONTRACT','INVALID_JSON','INVALID_FIELDS','BODY_TOO_LARGE','UNSUPPORTED_MEDIA_TYPE','UNKNOWN_ROUTE','UNAUTHENTICATED','DEVICE_DENIED','SCOPE_DENIED','ORIGIN_DENIED','CSRF_DENIED','MEMBERSHIP_DENIED','ACCESS_DENIED','SUPPORT_SIGNATURE_INVALID','SUPPORT_SIGNATURE_KEY_DENIED','SUPPORT_SIGNATURE_SCOPE_DENIED','SUPPORT_CONFIG_CONFLICT','SUPPORT_CONFIG_BASE_CONFLICT','SUPPORT_CONFIG_INTEGRITY_HOLD','SUPPORT_DEVICE_UNRESOLVED','STATE_CONFLICT','REQUEST_LIMIT','LIMITS_UNAVAILABLE','GLOBAL_LIMITS_UNAVAILABLE','KEY_UNAVAILABLE','CONFIG_UNAVAILABLE','SUPPORT_CONFIG_POLICY_UNAVAILABLE','SUPPORT_SIGNING_UNAVAILABLE','SUPPORT_CONFIG_RESPONSE_TOO_LARGE','SUPPORT_UNAVAILABLE']);
function publicError(error) {
  const status=error instanceof HttpError?error.status:503;
  const aliases={EMPTY_BODY:'INVALID_JSON',INVALID_UTF8:'INVALID_JSON',UNSUPPORTED_MEDIA:'UNSUPPORTED_MEDIA_TYPE',UNSUPPORTED_ENCODING:'UNSUPPORTED_MEDIA_TYPE',SUPPORT_CONFIG_INTEGRITY_CONFLICT:'SUPPORT_CONFIG_INTEGRITY_HOLD'};
  let code=aliases[error?.code]??error?.code;
  if(!PUBLIC_ERRORS.has(code))code=({400:'SUPPORT_INVALID_CONFIG_CONTRACT',401:'UNAUTHENTICATED',403:'SCOPE_DENIED',409:'SUPPORT_CONFIG_CONFLICT',413:'BODY_TOO_LARGE',415:'UNSUPPORTED_MEDIA_TYPE',429:'REQUEST_LIMIT'})[status]??'SUPPORT_UNAVAILABLE';
  return new HttpError(status,code);
}
const COMMON=['product',...CONFIG_EXPECTED_FIELDS,'operation_id','changes','effect_expires_at'];
const pick=(v,ks)=>Object.fromEntries(ks.map(k=>[k,v[k]]));
const json=strictJSON,clone=v=>json(canonical(v));
const clock=async repo=>(await one(repo,'SELECT '+NOW+' AS now')).now;
const result=(kind,value)=>({schema_version:'sdc.support.config-'+kind+'-response.v1',...value});
function bounded(v) {
  check(new TextEncoder().encode(JSON.stringify({...v,request_id:'00000000-0000-4000-8000-000000000000'})).byteLength<=16384,503,'SUPPORT_CONFIG_RESPONSE_TOO_LARGE');return v;
}
// Only internal table/column literals reach this helper. All values remain bound parameters.
const TIME=Symbol('database time');
function insert(table,v) {
  return ['INSERT INTO '+table+'('+Object.keys(v).join(',')+') SELECT '+Object.values(v).map(x=>x===TIME?'$TIME':'?').join(',')+' WHERE $COMMIT',Object.values(v).filter(x=>x!==TIME)];
}
const snapshot=(s,r)=>where('EXISTS(SELECT 1 FROM support_config_operations WHERE tenant_id=? AND operation_id=? AND state=? AND state_revision=? AND forward_report_id IS ? AND grant_id IS ? AND accept_id IS ? AND admission_id IS ? AND cleanup_requested=?)',s.tenant,r.operation_id,r.state,r.state_revision,r.forward_report_id,r.grant_id,r.accept_id,r.admission_id,r.cleanup_requested);
async function load(repo,s,id,device=null) {
  const r=await one(repo,'SELECT * FROM support_config_operations WHERE tenant_id=? AND operation_id=? AND installation_id=? AND environment=?'+(device?' AND device_id=?':''),[s.tenant,id,s.installation,s.environment,...(device?[device]:[])]);check(r);return r;
}
async function view(repo,s,r) {
  return {state:r.state,state_revision:r.state_revision,slot_held:r.slot_held===1,integrity_hold:Boolean(await one(repo,'SELECT 1 FROM support_config_integrity_holds WHERE tenant_id=? AND device_id=?',[s.tenant,r.device_id])),cleanup_requested:r.cleanup_requested===1};
}
async function reportRef(repo,s,r) {
  if(r.forward_report_id===null)return null;
  const p=await one(repo,'SELECT report_id,outcome_hash,sequence,phase,state FROM support_config_reports WHERE tenant_id=? AND operation_id=? AND report_id=?',[s.tenant,r.operation_id,r.forward_report_id]);check(p,503,'SUPPORT_CONFIG_UNAVAILABLE');return pick(p,['report_id','outcome_hash','sequence','phase','state']);
}
async function knownChain(repo,s,r,now) {
  const p=await one(repo,'SELECT payload FROM support_config_previews WHERE tenant_id=? AND preview_id=? AND operation_id=?',[s.tenant,r.preview_id,r.operation_id]);
  const k=await one(repo,'SELECT local_change_receipt,acceptance FROM support_config_acceptances WHERE tenant_id=? AND operation_id=?',[s.tenant,r.operation_id]);
  const n=await one(repo,'SELECT admission FROM support_config_admissions WHERE tenant_id=? AND operation_id=?',[s.tenant,r.operation_id]);
  check(p&&k&&n&&r.grant_payload,503,'SUPPORT_CONFIG_UNAVAILABLE');
  const c={intent:json(r.intent),approval:json(r.approval),preview:json(p.payload),receipt:json(k.local_change_receipt),acceptance:json(k.acceptance),operation:json(r.payload),admission:json(n.admission),grant:json(r.grant_payload)};
  await validateConfigAuthorizationChain(c,{now,allowExpired:true});check(c.operation.payload_hash===r.payload_hash&&await hashConfigGrant(c.grant)===r.grant_hash,503,'SUPPORT_CONFIG_UNAVAILABLE');return c;
}
const newQuota=(s,device,caseId)=>where('(SELECT COUNT(*) FROM support_config_requests WHERE tenant_id=? AND device_id=? AND case_id=? AND kind NOT IN (\'report\',\'status\'))<240',s.tenant,device,caseId);
function availableSlot(s,device,caseId) {
  const unresolved="('proposed','approved','queued','locally_admitted','grant_consumed','running','unknown')";
  return where('NOT EXISTS(SELECT 1 FROM support_config_operations WHERE tenant_id=? AND device_id=? AND slot_held=1) AND NOT EXISTS(SELECT 1 FROM support_operations WHERE tenant_id=? AND device_id=? AND state IN '+unresolved+') AND NOT EXISTS(SELECT 1 FROM support_restart_operations WHERE tenant_id=? AND device_id=? AND state IN '+unresolved+') AND (SELECT COUNT(*) FROM support_operations WHERE tenant_id=? AND case_id=?)+(SELECT COUNT(*) FROM support_restart_operations WHERE tenant_id=? AND case_id=?)+(SELECT COUNT(*) FROM support_config_operations WHERE tenant_id=? AND case_id=?)<20',s.tenant,device,s.tenant,device,s.tenant,device,s.tenant,caseId,s.tenant,caseId,s.tenant,caseId);
}
async function priorRequest(repo,s,auth,id,kind,r,{metadata=false}={}) {
  const old=await one(repo,'SELECT * FROM support_config_requests WHERE tenant_id=? AND device_id=? AND request_id=?',[s.tenant,auth.device,id]);
  if(old){check(old.case_id===(r?.case_id??old.case_id));conflict(old.operation_id===(r?.operation_id??null)&&old.kind===kind&&old.body_hash===auth.bodyHash);if(!metadata)check(old.key_id===auth.key);}
  return old;
}
async function deviceSave(repo,s,auth,id,kind,r,data,g,writes=[],{replayGuard=g,metadata=false,prior=null}={}) {
  bounded(data);
  const saved=async old=>{await configCommit(repo,s,'replay',replayGuard,[],{auth,resource:r?.operation_id??old.case_id});return json(old.response);};
  if(prior)return saved(prior);
  const b=r?json(r.intent):null,record={tenant_id:s.tenant,device_id:auth.device,request_id:id,case_id:r.case_id,kind,body_hash:auth.bodyHash,operation_id:r.operation_id??null,key_id:auth.key,claim_id:b?.claim_id??r.claim_id,response:canonical(data),commit_id:crypto.randomUUID(),created_at:TIME};
  try {await configCommit(repo,s,kind,g,[...writes,insert('support_config_requests',record)],{auth,resource:r.operation_id??r.case_id,requestId:record.commit_id});return data;}
  catch(e){const old=await priorRequest(repo,s,auth,id,kind,r,{metadata});if(!old)throw e;return saved(old);}
}
async function adminSave(repo,s,admin,id,kind,r,hash,data,g,authorization,writes=[]) {
  bounded(data);const by=await actorRef(admin);
  const saved=async old=>{check(old.actor_ref===by&&old.case_id===r.case_id);conflict(old.operation_id===r.operation_id&&old.kind===kind&&old.body_hash===hash);await configCommit(repo,s,'admin_replay',g,[],{admin,authorization,resource:r.operation_id});return {status:200,data:json(old.response)};};
  const prior=await one(repo,'SELECT * FROM support_config_admin_requests WHERE tenant_id=? AND request_id=?',[s.tenant,id]);if(prior)return saved(prior);
  const commitId=crypto.randomUUID();
  try {await configCommit(repo,s,kind,g,[...writes,insert('support_config_admin_requests',{tenant_id:s.tenant,request_id:id,case_id:r.case_id,operation_id:r.operation_id,kind,body_hash:hash,actor_ref:by,response:canonical(data),commit_id:commitId,created_at:TIME})],{admin,authorization,resource:r.operation_id,requestId:commitId});return {status:200,data};}
  catch(e){const old=await one(repo,'SELECT * FROM support_config_admin_requests WHERE tenant_id=? AND request_id=?',[s.tenant,id]);if(!old)throw e;return saved(old);}
}
async function excerpt(body,env,s,repo,admin,p,now) {
  const row=await one(repo,'SELECT * FROM support_transfers WHERE tenant_id=? AND transfer_id=? AND case_id=? AND device_id=? AND installation_id=? AND environment=?',[s.tenant,body.excerpt_transfer_id,body.case_id,body.device_id,s.installation,s.environment]);check(row);
  const binding=json(row.binding),tp=await transferPolicy(env);
  check(binding.data_type==='config_excerpt'&&binding.direction==='device_to_central'&&binding.policy_revision===tp.policy_revision&&binding.policy_hash===tp.hash);
  // The available excerpt outlives the consumed five-minute transfer request; config still requires its own new approval.
  const g=all(transferAdminGuard(env,s,admin,{device:body.device_id,read:true}),transferCurrentGuard(env,s,row,tp,{approval:false}),transferPolicyGuard(env,tp),where('EXISTS(SELECT 1 FROM support_transfers WHERE tenant_id=? AND transfer_id=? AND state=\'available\' AND deny_reason=\'none\' AND content_expires_at>'+NOW+' AND sha256=? AND object_version=? AND binding=?)',s.tenant,row.transfer_id,row.sha256,row.object_version,row.binding));
  check(await permitted(repo,g));
  const raw=await readVerified(env.SUPPORT_ARTIFACTS,row.object_key,transferDescriptor(row),row.object_version);validateTransferPayload(raw,{dataType:binding.data_type,payloadSchema:binding.payload_schema,caseId:body.case_id,now});
  const v=json(new TextDecoder('utf-8',{fatal:true}).decode(raw));
  check(v.profile_id===body.config_profile_id&&Number.isSafeInteger(v.base_revision)&&v.base_revision>0&&body.changes[0].from===v.settings.poll_interval_seconds,409,'SUPPORT_CONFIG_CONFLICT');
  return {row,binding,value:v,guard:g};
}
async function propose(body,env,s,repo,admin,hash,now) {
  const authorization=configAdminGuard(env,s,admin,{device:body.device_id}),p=await configPolicy(env),by=await actorRef(admin);
  const cg=caseGuard(env,s,{caseId:body.case_id,deviceId:body.device_id,actor:admin,caseEpoch:body.case_epoch,consentEpoch:body.local_consent_epoch});check(await permitted(repo,all(authorization,cg)));
  const existing=await one(repo,'SELECT * FROM support_config_operations WHERE tenant_id=? AND operation_id=?',[s.tenant,body.operation_id]);
  if(existing){check(existing.case_id===body.case_id&&existing.device_id===body.device_id&&existing.installation_id===s.installation&&existing.environment===s.environment);conflict(existing.request_hash===hash&&existing.proposal_id===body.proposal_id&&existing.requested_by===by);const g=await configCurrentGuard(env,s,repo,existing,p,{approval:false,now});return adminSave(repo,s,admin,body.proposal_id,'propose',existing,hash,result('propose',{intent:json(existing.intent),operation:await view(repo,s,existing)}),g,authorization);}
  const c=await one(repo,'SELECT c.*,cc.expires_at AS consent_expires_at,tc.consent_expires_at AS monitoring_expires_at FROM support_cases c JOIN support_case_consents cc ON cc.tenant_id=c.tenant_id AND cc.case_id=c.case_id AND cc.case_epoch=c.case_epoch LEFT JOIN tenant_contracts tc ON tc.tenant_id=c.tenant_id WHERE c.tenant_id=? AND c.case_id=? AND cc.revoked_at IS NULL',[s.tenant,body.case_id]);check(c);
  const ex=await excerpt(body,env,s,repo,admin,p,now),b=ex.binding,t=await clock(repo),effect=Math.min(t+body.duration_ms,c.expires_at,c.consent_expires_at,c.monitoring_expires_at??Number.MAX_SAFE_INTEGER);
  const i=validateConfigIntent({schema_version:'sdc.support.config-intent.v1',...pick(b,['product',...CONFIG_EXPECTED_FIELDS.filter(k=>!['audience','config_profile_id','base_revision'].includes(k))]),audience:env.AUDIENCE,operation_id:body.operation_id,proposal_id:body.proposal_id,config_profile_id:body.config_profile_id,base_revision:ex.value.base_revision,changes:body.changes,effect_expires_at:effect,excerpt_transfer_id:ex.row.transfer_id,excerpt_sha256:ex.row.sha256,restore:'from_if_own_generation',requested_by:by,issued_at:t},{now:t});
  check(i.case_epoch===body.case_epoch&&i.local_consent_epoch===body.local_consent_epoch);
  const reg=configRegistration(p,i,t),intentHash=await hashConfigIntent(i),r={...pick(i,['operation_id','case_id','device_id']),intent:canonical(i),requested_by:by,requester_issuer:admin.issuer,requester_subject:admin.subject,expires_at:effect,config_authority_revision:p.policy_revision,config_authority_hash:p.hash,device_registration_id:reg.registration_id,state:'proposed',state_revision:0,slot_held:1,cleanup_requested:0};
  const slot=all(availableSlot(s,body.device_id,body.case_id),await releaseApplySlot(repo,s,body.device_id,body.case_id),await autoUnresolvedSlot(repo,s,body.device_id));conflict(await permitted(repo,slot));
  const g=all(authorization,cg,ex.guard,slot,await configCurrentGuard(env,s,repo,r,p,{approval:false,now:t}),where(NOW+'=?',t),where('NOT EXISTS(SELECT 1 FROM support_config_operations WHERE tenant_id=? AND operation_id=?)',s.tenant,i.operation_id));
  const row={tenant_id:s.tenant,...pick(i,['operation_id','case_id']),installation_id:s.installation,environment:s.environment,...pick(i,['device_id','key_id','claim_id','realm_epoch','policy_epoch','device_epoch','case_epoch','local_consent_epoch','config_profile_id','base_revision']),changes:canonical(i.changes),effect_expires_at:effect,config_authority_revision:p.policy_revision,config_authority_hash:p.hash,device_registration_id:reg.registration_id,proposal_id:i.proposal_id,request_hash:hash,requested_by:by,requester_issuer:admin.issuer,requester_subject:admin.subject,excerpt_transfer_id:i.excerpt_transfer_id,excerpt_sha256:i.excerpt_sha256,intent:canonical(i),intent_hash:intentHash,created_at:TIME,expires_at:effect,updated_at:TIME};
  return adminSave(repo,s,admin,body.proposal_id,'propose',r,hash,result('propose',{intent:i,operation:await view(repo,s,r)}),g,authorization,[insert('support_config_operations',row)]);
}
async function approve(body,env,s,repo,admin,hash,now) {
  const r=await load(repo,s,body.operation_id),p=await configPolicy(env),authorization=configAdminGuard(env,s,admin,{device:r.device_id,approver:true}),by=await actorRef(admin);
  conflict(r.intent_hash===body.intent_hash);const g=all(authorization,await configCurrentGuard(env,s,repo,r,p,{approval:false,now}),caseGuard(env,s,{caseId:r.case_id,deviceId:r.device_id,actor:admin,permission:'case.approve'}));check(await permitted(repo,g));
  if(r.approval_id!==null){conflict(r.approval_id===body.approval_id&&r.approval_request_hash===hash&&r.approver_issuer===admin.issuer&&r.approver_subject===admin.subject);return adminSave(repo,s,admin,body.approval_id,'approve',r,hash,result('approve',{approval:json(r.approval),operation:await view(repo,s,r)}),g,authorization);}
  conflict(r.state==='proposed');
  const t=await clock(repo),a={schema_version:'sdc.support.config-approval.v1',operation_id:r.operation_id,proposal_id:r.proposal_id,intent_hash:r.intent_hash,approval_id:body.approval_id,approved_by:by,effect_expires_at:r.effect_expires_at,issued_at:t,not_before:t,expires_at:r.expires_at};a.approval_hash=await hashConfigApproval(a);await validateConfigApproval(a,{now:t,intent:json(r.intent)});
  return adminSave(repo,s,admin,body.approval_id,'approve',r,hash,result('approve',{approval:a,operation:{...await view(repo,s,r),state:'approved'}}),all(g,snapshot(s,r),where(NOW+'=? AND ? IS NULL',t,r.approval_id)),authorization,[["UPDATE support_config_operations SET state='approved',approval_id=?,approval_request_hash=?,approval_hash=?,approval=?,approver_issuer=?,approver_subject=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT",[a.approval_id,hash,a.approval_hash,canonical(a),admin.issuer,admin.subject,s.tenant,r.operation_id]]]);
}
async function readAdmin(body,env,s,repo,admin) {
  const g=all(configAdminGuard(env,s,admin,{device:body.device_id,read:true}),caseGuard(env,s,{caseId:body.case_id,deviceId:body.device_id,actor:admin,permission:'case.read'})),pg=packed(g);check(await permitted(repo,g));
  const found=await rows(repo,'SELECT * FROM support_config_operations WHERE tenant_id=? AND case_id=? AND device_id=? AND installation_id=? AND environment=? AND ('+pg.sql+') ORDER BY created_at,operation_id LIMIT 20',[s.tenant,body.case_id,body.device_id,s.installation,s.environment,...pg.args]);
  const operations=[];for(const r of found)operations.push({...pick(r,['operation_id','config_profile_id','base_revision','effect_expires_at','intent_hash','approval_hash']),changes:json(r.changes),operation:await view(repo,s,r),report:await reportRef(repo,s,r)});
  check(await permitted(repo,g));return {status:200,data:bounded(result('read',{case_id:body.case_id,device_id:body.device_id,operations}))};
}
async function revoke(body,env,s,repo,admin,hash) {
  const r=await load(repo,s,body.operation_id),authorization=configAdminGuard(env,s,admin,{device:r.device_id,read:true});check(Number.isSafeInteger(admin.csrfExpiresAt),403,'CSRF_DENIED');
  // Cancellation may outlive the original effect/registry, but still needs the current operator and retained case grant.
  const g=all(authorization,caseGuard(env,s,{caseId:r.case_id,deviceId:r.device_id,actor:admin,permission:'case.operate'}));check(await permitted(repo,g));
  const pre=r.grant_id===null&&r.slot_held===1,next={...r,state:pre?'canceled':r.state,slot_held:pre?0:r.slot_held,cleanup_requested:1};
  return adminSave(repo,s,admin,body.revoke_id,'revoke',r,hash,result('revoke',{operation_id:r.operation_id,operation:await view(repo,s,next)}),all(g,snapshot(s,r)),authorization,[["UPDATE support_config_operations SET state=?,slot_held=?,cleanup_requested=1,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT",[next.state,next.slot_held,s.tenant,r.operation_id]]]);
}
export async function configurationAdminMutation(path,body,env,s,repo,admin,_id,now,options={}) {
  try {
  const kind=path.slice(ADMIN.length);check(path.startsWith(ADMIN)&&['propose','approve','revoke','read'].includes(kind),400,'UNKNOWN_ROUTE');body=validateConfigAdmin(kind,body);
  if(kind==='read')return await readAdmin(body,env,s,repo,admin);
  const hash=options.requestHash??await digest(canonical(body));check(typeof hash==='string'&&/^[0-9a-f]{64}$/.test(hash),400,'SUPPORT_INVALID_CONFIG_CONTRACT');
  return await {propose,approve,revoke}[kind](body,env,s,repo,admin,hash,now);
  }catch(e){throw publicError(e);}
}

async function preview(body,env,s,repo,auth,now) {
  const r=await load(repo,s,body.operation_id,auth.device),p=await configPolicy(env),g=await configCurrentGuard(env,s,repo,r,p,{auth,now}),prior=await priorRequest(repo,s,auth,body.preview_id,'preview',r);check(await permitted(repo,g));
  if(prior){const saved=await one(repo,'SELECT expires_at FROM support_config_previews WHERE tenant_id=? AND preview_id=? AND operation_id=?',[s.tenant,body.preview_id,r.operation_id]);check(saved);return deviceSave(repo,s,auth,body.preview_id,'preview',r,json(prior.response),all(g,where('?>'+NOW,saved.expires_at)),[],{prior});}
  conflict(r.state==='approved'&&r.preview_id===null&&r.accept_id===null);
  const t=await clock(repo),i=json(r.intent),a=await validateConfigApproval(json(r.approval),{now:t,intent:i}),signing=configSigning(env),pin=signing.keys.find(k=>k.kid===signing.kid);
  const payload={schema_version:'sdc.support.config-consent-preview.v1',...pick(i,COMMON),proposal_id:i.proposal_id,preview_id:body.preview_id,intent_hash:r.intent_hash,approval_hash:a.approval_hash,requested_by:i.requested_by,approved_by:a.approved_by,issued_at:t,not_before:t,expires_at:Math.min(t+CONFIG_LIMITS.preview_ttl_ms,a.expires_at,pin.expires_at)};
  await validateConfigConsentPreview(payload,{now:t,intent:i,approval:a});const envelope=await signConfigPayload(payload,{...signing,purpose:'config-consent-preview',now:t}),ph=await hashConfigPreview(payload),data=result('preview',{intent:i,approval:a,preview:envelope});
  return deviceSave(repo,s,auth,body.preview_id,'preview',r,data,all(g,snapshot(s,r),newQuota(s,auth.device,r.case_id),where(NOW+'=? AND ?>'+NOW,t,payload.expires_at)),[
    insert('support_config_previews',{tenant_id:s.tenant,device_id:auth.device,preview_id:body.preview_id,operation_id:r.operation_id,case_id:r.case_id,key_id:auth.key,claim_id:i.claim_id,body_hash:auth.bodyHash,payload_hash:ph,payload:canonical(payload),envelope:canonical(envelope),response:canonical(data),created_at:TIME,expires_at:payload.expires_at}),
    ['UPDATE support_config_operations SET preview_id=?,preview_payload_hash=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT',[body.preview_id,ph,s.tenant,r.operation_id]],
  ],{replayGuard:all(g,where('?>'+NOW,payload.expires_at))});
}
async function accept(body,env,s,repo,auth,now) {
  exactFields(body,['control','receipt']);const c=validateConfigControl('accept',body.control,{now}),r=await load(repo,s,c.operation_id,auth.device),p=await configPolicy(env),g=await configCurrentGuard(env,s,repo,r,p,{auth,now}),prior=await priorRequest(repo,s,auth,c.accept_id,'accept',r);check(await permitted(repo,g));
  if(prior)return deviceSave(repo,s,auth,c.accept_id,'accept',r,json(prior.response),g,[],{prior});
  conflict(r.state==='approved'&&r.accept_id===null&&r.preview_id===c.preview_id&&r.preview_payload_hash===c.preview_payload_hash);
  const saved=await one(repo,'SELECT payload FROM support_config_previews WHERE tenant_id=? AND device_id=? AND preview_id=? AND operation_id=?',[s.tenant,auth.device,c.preview_id,r.operation_id]);check(saved);
  const t=await clock(repo),i=json(r.intent),a=json(r.approval),pv=json(saved.payload),receipt=await validateConfigLocalChangeReceipt(body.receipt,{now:t,preview:pv,intent:i,approval:a}),rh=await hashConfigLocalChangeReceipt(receipt);
  conflict(receipt.local_change_receipt_id===c.local_change_receipt_id&&rh===c.local_change_receipt_hash&&receipt.preview_payload_hash===c.preview_payload_hash);
  const k={schema_version:'sdc.support.config-acceptance.v1',...pick(i,COMMON),accept_id:c.accept_id,preview_id:c.preview_id,preview_payload_hash:c.preview_payload_hash,local_change_receipt_id:c.local_change_receipt_id,local_change_receipt_hash:rh,accepted_at:t,expires_at:Math.min(i.effect_expires_at,a.expires_at)};await validateConfigAcceptance(k,{now:t,receipt,preview:pv,intent:i,approval:a});
  const signing=configSigning(env),pin=signing.keys.find(x=>x.kid===signing.kid),o={schema_version:'sdc.support.config-operation.v1',...pick(i,COMMON),intent_hash:r.intent_hash,approval_hash:a.approval_hash,approval_id:a.approval_id,preview_id:c.preview_id,preview_payload_hash:c.preview_payload_hash,local_change_receipt_id:c.local_change_receipt_id,local_change_receipt_hash:rh,issued_at:t,not_before:t,expires_at:Math.min(k.expires_at,pin.expires_at)};o.payload_hash=await hashConfigPayload(o);
  const envelope=await signConfigPayload(o,{...signing,purpose:'config-operation',now:t}),data=result('accept',{acceptance:k});
  return deviceSave(repo,s,auth,c.accept_id,'accept',r,data,all(g,snapshot(s,r),newQuota(s,auth.device,r.case_id),where(NOW+'=? AND ?>'+NOW,t,receipt.expires_at)),[
    insert('support_config_acceptances',{tenant_id:s.tenant,device_id:auth.device,accept_id:c.accept_id,operation_id:r.operation_id,preview_id:c.preview_id,case_id:r.case_id,key_id:auth.key,claim_id:i.claim_id,local_change_receipt_id:c.local_change_receipt_id,local_change_receipt_hash:rh,local_change_receipt:canonical(receipt),preview_payload_hash:c.preview_payload_hash,body_hash:auth.bodyHash,acceptance:canonical(k),acceptance_hash:await hashConfigAcceptance(k),response:canonical(data),created_at:TIME,expires_at:k.expires_at}),
    ['UPDATE support_config_operations SET accept_id=?,local_change_receipt_id=?,local_change_receipt_hash=?,payload=?,payload_hash=?,envelope=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT',[c.accept_id,c.local_change_receipt_id,rh,canonical(o),o.payload_hash,canonical(envelope),s.tenant,r.operation_id]],
  ],{replayGuard:g});
}
async function poll(body,env,s,repo,auth,now) {
  const p=await configPolicy(env),old=await one(repo,'SELECT * FROM support_config_requests WHERE tenant_id=? AND device_id=? AND request_id=?',[s.tenant,auth.device,body.poll_id]);
  const r=old?.operation_id?await load(repo,s,old.operation_id,auth.device):await one(repo,"SELECT * FROM support_config_operations WHERE tenant_id=? AND device_id=? AND case_id=? AND installation_id=? AND environment=? AND slot_held=1 AND accept_id IS NOT NULL ORDER BY created_at LIMIT 1",[s.tenant,auth.device,body.case_id,s.installation,s.environment]);
  if(!r||old?.operation_id===null){
    const {payload:c,guard:current}=await consentPreviewContext({case_id:body.case_id,preview_id:body.poll_id},env,s,repo,auth,now);
    const reg=configRegistration(p,{...c,config_profile_id:'support-poll'},now),g=all(current,configRealmGuard(env),configPolicyGuard(env,p),noConfigIntegrityHold(s,auth.device),
      localConsentGuard(s,auth,{caseId:c.case_id,caseEpoch:c.case_epoch,consentEpoch:c.local_consent_epoch}),await provisionDeviceGuard(env,s,repo,auth,'support'),
      where('?<='+NOW+' AND ?>'+NOW,reg.not_before,reg.expires_at));
    check(await permitted(repo,g));const context={operation_id:null,case_id:c.case_id,intent:canonical(c)},prior=await priorRequest(repo,s,auth,body.poll_id,'poll',context);
    return deviceSave(repo,s,auth,body.poll_id,'poll',context,result('poll',{context:null}),all(g,newQuota(s,auth.device,c.case_id)),[],{prior,replayGuard:g});
  }
  check(r.case_id===body.case_id);const g=await configCurrentGuard(env,s,repo,r,p,{accepted:true,auth,now});check(await permitted(repo,g));
  const prior=await priorRequest(repo,s,auth,body.poll_id,'poll',r);if(prior)return deviceSave(repo,s,auth,body.poll_id,'poll',r,json(prior.response),g,[],{prior});
  const k=await one(repo,'SELECT acceptance FROM support_config_acceptances WHERE tenant_id=? AND operation_id=?',[s.tenant,r.operation_id]),n=await one(repo,'SELECT admission FROM support_config_admissions WHERE tenant_id=? AND operation_id=?',[s.tenant,r.operation_id]);check(k);
  const data=result('poll',{context:{intent:json(r.intent),approval:json(r.approval),acceptance:json(k.acceptance),operation:json(r.envelope),admission:n?json(n.admission):null}});
  return deviceSave(repo,s,auth,body.poll_id,'poll',r,data,all(g,snapshot(s,r),newQuota(s,auth.device,r.case_id)),r.state==='approved'?[["UPDATE support_config_operations SET state='queued',updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT",[s.tenant,r.operation_id]]]:[],{replayGuard:g});
}
async function admit(body,env,s,repo,auth,now) {
  const r=await load(repo,s,body.operation_id,auth.device),p=await configPolicy(env),g=await configCurrentGuard(env,s,repo,r,p,{accepted:true,auth,now}),prior=await priorRequest(repo,s,auth,body.admission_id,'admit',r);check(await permitted(repo,g));
  conflict(r.payload_hash===body.payload_hash&&r.base_revision===body.current_revision);
  if(prior)return deviceSave(repo,s,auth,body.admission_id,'admit',r,json(prior.response),g,[],{prior});
  conflict(r.state==='queued'&&r.admission_id===null);const t=await clock(repo),o=json(r.payload),n={schema_version:'sdc.support.config-admission.v1',...pick(o,COMMON),...pick(body,['admission_id','receipt_id','payload_hash','owner_generation','current_revision']),admitted_at:t,expires_at:o.expires_at};await validateConfigAdmission(n,{now:t,operation:o});const data=result('admit',{admission:n});
  return deviceSave(repo,s,auth,body.admission_id,'admit',r,data,all(g,snapshot(s,r),newQuota(s,auth.device,r.case_id),where(NOW+'=? AND ?>'+NOW,t,n.expires_at),await autoUnresolvedSlot(repo,s,auth.device)),[
    insert('support_config_admissions',{tenant_id:s.tenant,device_id:auth.device,...pick(body,['admission_id','receipt_id','owner_generation','current_revision','payload_hash']),operation_id:r.operation_id,case_id:r.case_id,key_id:auth.key,claim_id:o.claim_id,body_hash:auth.bodyHash,admission:canonical(n),admission_hash:await hashConfigAdmission(n),response:canonical(data),created_at:TIME,expires_at:n.expires_at}),
    ["UPDATE support_config_operations SET state='locally_admitted',receipt_id=?,admission_id=?,owner_generation=?,current_revision=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT",[body.receipt_id,body.admission_id,body.owner_generation,body.current_revision,s.tenant,r.operation_id]],
  ],{replayGuard:g});
}
async function grant(body,env,s,repo,auth,now) {
  const r=await load(repo,s,body.operation_id,auth.device),p=await configPolicy(env),g=await configCurrentGuard(env,s,repo,r,p,{accepted:true,auth,now}),prior=await priorRequest(repo,s,auth,body.grant_request_id,'grant',r);check(await permitted(repo,g));
  conflict(r.payload_hash===body.payload_hash&&r.receipt_id===body.receipt_id&&r.admission_id===body.admission_id&&r.base_revision===body.current_revision);
  if(prior)return deviceSave(repo,s,auth,body.grant_request_id,'grant',r,json(prior.response),all(g,where('?>'+NOW,r.grant_expires_at)),[],{prior});
  conflict(r.state==='locally_admitted'&&r.grant_id===null);const nr=await one(repo,'SELECT admission FROM support_config_admissions WHERE tenant_id=? AND operation_id=? AND admission_id=?',[s.tenant,r.operation_id,body.admission_id]);check(nr);
  const t=await clock(repo),o=json(r.payload),n=json(nr.admission),signing=configSigning(env),pin=signing.keys.find(x=>x.kid===signing.kid),registration=configRegistration(p,o,t),w=grantWindow(env,s,r,'support_config_operations');
  const local=where('tenant_id=? AND device_id=? AND case_id=? AND key_id=? AND claim_id=? AND case_epoch=? AND local_consent_epoch=? AND device_epoch=?',s.tenant,auth.device,r.case_id,auth.key,r.claim_id,r.case_epoch,r.local_consent_epoch,r.device_epoch);
  const lifetime=await one(repo,'SELECT MIN(('+w.sql+'),?,COALESCE((SELECT expires_at FROM device_credentials WHERE tenant_id=? AND device_id=? AND key_id=?),9007199254740991),COALESCE((SELECT MIN(expires_at) FROM support_local_consents WHERE '+local.sql+'),0),COALESCE((SELECT i.expires_at FROM provision_heads h JOIN provision_issuances i ON i.tenant_id=h.tenant_id AND i.provision_id=h.provision_id WHERE h.tenant_id=? AND h.device_id=? AND h.profile_id=\'support\' AND h.state=\'active\'),9007199254740991)) AS until',[...w.args,registration.expires_at,s.tenant,auth.device,auth.key,...local.args,s.tenant,auth.device]);
  check(Number.isSafeInteger(lifetime?.until)&&lifetime.until>t);
  const v={schema_version:'sdc.support.config-execution-grant.v1',...pick(o,COMMON),payload_hash:o.payload_hash,grant_id:crypto.randomUUID(),grant_request_id:body.grant_request_id,receipt_id:n.receipt_id,admission_id:n.admission_id,owner_generation:n.owner_generation,current_revision:n.current_revision,issued_at:t,not_before:t,expires_at:Math.min(t+CONFIG_LIMITS.grant_ttl_ms,o.expires_at,pin.expires_at,lifetime.until)},envelope=await signConfigPayload(v,{...signing,purpose:'config-execution-grant',now:t}),data=result('grant',{admission:n,grant:envelope});
  const expiry=all(where('?<=('+w.sql+')',v.expires_at,...w.args),where('EXISTS(SELECT 1 FROM device_credentials WHERE tenant_id=? AND device_id=? AND key_id=? AND (expires_at IS NULL OR expires_at>=?)) AND EXISTS(SELECT 1 FROM support_local_consents WHERE '+local.sql+' AND expires_at>=?)',s.tenant,auth.device,auth.key,v.expires_at,...local.args,v.expires_at));
  return deviceSave(repo,s,auth,body.grant_request_id,'grant',r,data,all(g,snapshot(s,r),expiry,newQuota(s,auth.device,r.case_id),where(NOW+'=? AND ?>'+NOW,t,v.expires_at),await autoUnresolvedSlot(repo,s,auth.device)),[["UPDATE support_config_operations SET state='grant_consumed',grant_request_id=?,grant_id=?,grant_payload=?,grant_hash=?,grant_envelope=?,grant_expires_at=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT",[v.grant_request_id,v.grant_id,canonical(v),await hashConfigGrant(v),canonical(envelope),v.expires_at,s.tenant,r.operation_id]]],{replayGuard:all(g,expiry,where('?>'+NOW,v.expires_at))});
}
async function metadata(body,env,s,repo,auth,now,kind,reconciled=false) {
  const r=await load(repo,s,body.operation_id,auth.device);check(r.receipt_id===body.receipt_id&&r.payload_hash===body.payload_hash&&r.admission_id!==null);
  const g=await configMetadataGuard(env,s,repo,r,auth);check(await permitted(repo,g));
  if(kind==='status'){
    const prior=await priorRequest(repo,s,auth,body.status_id,kind,r,{metadata:true}),data=result('status',{operation_id:r.operation_id,receipt_id:r.receipt_id,report:await reportRef(repo,s,r),operation:await view(repo,s,r)});
    return deviceSave(repo,s,auth,body.status_id,kind,r,data,g,[],{prior,metadata:true});
  }
  check(r.grant_id!==null);const c=await knownChain(repo,s,r,now),outcome=await validateConfigOutcome(body,{now,operation:c.operation,grant:c.grant,admission:c.admission}),outcomeHash=await hashConfigOutcome(outcome),prior=await priorRequest(repo,s,auth,body.report_id,kind,r,{metadata:true});
  if(prior)return deviceSave(repo,s,auth,body.report_id,kind,r,json(prior.response),g,[],{prior,metadata:true});
  try {
  // The forward proof contains all earlier facts. Compare it and any exact sequence collision, without an unbounded history scan.
  const history=await rows(repo,'SELECT * FROM support_config_reports WHERE tenant_id=? AND operation_id=? AND (report_id=? OR sequence=?)',[s.tenant,r.operation_id,r.forward_report_id,outcome.sequence]);
  let contradiction=null;
  for(const previous of history) {
    const other=json(previous.outcome);
    if(previous.sequence===outcome.sequence&&previous.outcome_hash!==outcomeHash){contradiction={previous,reason:'SEQUENCE_CONFLICT'};break;}
    try {const [high,low]=outcome.sequence>other.sequence?[outcome,other]:[other,outcome];await validateConfigOutcome(high,{now,operation:c.operation,grant:c.grant,admission:c.admission,previous:low});}
    catch {contradiction={previous,reason:other.terminal_receipt||outcome.terminal_receipt?'TERMINAL_CONFLICT':'FACT_CONFLICT'};break;}
  }
  if(contradiction){
    if(!await one(repo,'SELECT 1 FROM support_config_integrity_holds WHERE tenant_id=? AND device_id=?',[s.tenant,auth.device]))await configCommit(repo,s,'integrity_conflict',all(g,snapshot(s,r)),[
      insert('support_config_integrity_holds',{tenant_id:s.tenant,device_id:auth.device,hold_id:crypto.randomUUID(),operation_id:r.operation_id,case_id:r.case_id,installation_id:s.installation,environment:s.environment,realm_epoch:env.REALM_EPOCH,payload_hash:r.payload_hash,receipt_id:r.receipt_id,admission_id:r.admission_id,grant_id:r.grant_id,sequence:outcome.sequence,existing_hash:contradiction.previous.outcome_hash,incoming_hash:outcomeHash,reason:contradiction.reason,created_at:TIME}),
    ],{auth,resource:r.operation_id});
    throw new HttpError(409,'SUPPORT_CONFIG_INTEGRITY_CONFLICT');
  }
  const advanced=r.slot_held===1&&outcome.sequence>r.state_revision,disposition=advanced?'advanced':'history',held=configSlotHeld(outcome.state,{terminalReceipt:outcome.terminal_receipt}),next=advanced?{...r,state:outcome.state,state_revision:outcome.sequence,slot_held:held?1:0}:r;
  const data=result('report',{operation_id:r.operation_id,receipt_id:r.receipt_id,report_id:outcome.report_id,outcome_hash:outcomeHash,disposition,operation:await view(repo,s,next)});
  return await deviceSave(repo,s,auth,body.report_id,kind,r,data,all(g,snapshot(s,r)),[
    insert('support_config_reports',{tenant_id:s.tenant,device_id:auth.device,report_id:outcome.report_id,operation_id:r.operation_id,case_id:r.case_id,...pick(outcome,['receipt_id','admission_id','admission_hash','grant_id','grant_hash','owner_generation']),body_hash:auth.bodyHash,outcome_hash:outcomeHash,outcome:canonical(outcome),sequence:outcome.sequence,phase:outcome.phase,state:outcome.state,terminal_kind:outcome.terminal_receipt?.kind??null,disposition,observed_at:outcome.observed_at,created_at:TIME}),
    ...(advanced?[["UPDATE support_config_operations SET state=?,state_revision=?,slot_held=?,forward_report_id=?,forward_report_hash=?,terminal_report_id=?,observed_at=?,updated_at=$TIME WHERE tenant_id=? AND operation_id=? AND $COMMIT",[outcome.state,outcome.sequence,held?1:0,outcome.report_id,outcomeHash,held?null:outcome.report_id,outcome.observed_at,s.tenant,r.operation_id]]]:[]),
  ],{replayGuard:g,metadata:true});
  }catch(e){
    // A competing immutable report may have won after our read. Reconcile this same ID once; never repeat a device effect.
    if(!reconciled&&e?.code!=='SUPPORT_CONFIG_INTEGRITY_CONFLICT'&&(!(e instanceof HttpError)||e.status===409||e.status>=500))return metadata(body,env,s,repo,auth,repo.now(),kind,true);
    throw e;
  }
}
export function createConfigurationBroker(now=()=>Date.now(),{observer=null}={}) {
  const routes={'cases/preview':['preview',preview],'cases/accept':['accept',accept],'requests/poll':['poll',poll],'operations/admit':['admit',admit],'operations/grant':['grant',grant],'operations/report':['report',metadata],'operations/status':['status',metadata]};
  return {async fetch(request,env){const id=crypto.randomUUID();try {
    const path=boundary(request,env,'SUPPORT_HOST'),suffix=path.slice(DEVICE.length),entry=path.startsWith(DEVICE)&&Object.hasOwn(routes,suffix)?routes[suffix]:null;
    check(request.method==='POST'&&entry&&!request.headers.has('range'),400,'UNKNOWN_ROUTE');scope(env);
    const [kind,handler]=entry,{raw,body}=await readJSON(request);check(!(raw[0]===239&&raw[1]===187&&raw[2]===191),400,'INVALID_JSON');
    const isMetadata=['report','status'].includes(kind),identity={device_id:request.headers.get('x-sdc-device'),key_id:request.headers.get('x-sdc-key-id')},s=await (isMetadata?resolveConfigMetadataScope:resolveDeviceScope)(env.FLEET_DB,identity,env);check(s.environment===env.ENVIRONMENT);
    const repo=new FleetRepository(env.FLEET_DB,now,{tenant:s.tenant,globalLimits:true}),auth=await verifyDevice(request,raw,env,s,repo,now());configDeviceAuth(env,s,auth,{metadata:isMetadata});
    const value=kind==='accept'?body:validateConfigControl(kind,body,{now:now()}),data=await handler(value,env,s,repo,auth,now(),kind);return response(200,bounded(data),id);
  }catch(e){
    const failure=publicError(e);
    await reportPlatformFailure(observer,'support',e,env,now(),{status:failure.status});
    return response(failure.status,{code:failure.code},id);
  }}};
}
