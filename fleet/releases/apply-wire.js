import { HttpError, exactFields, strictJSON, digest } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { canonical, PURPOSE_CODES } from '../support/contracts.js';
import { RELEASE_EXPECTED_FIELDS, validateReleaseState, releasePlanBlockers, hashReleasePreconditions } from './contracts.js';

// R5b CONTRACT: closed release-apply family (docs/design/r5b-central-layout.md). Pure shapes, hashes and bindings only;
// current DB authority, the product owner's journal and real evidence stay with the callers.
export const APPLY_PURPOSES=Object.freeze(['release-apply-consent-preview','release-apply-operation','release-apply-execution-grant']);
export const APPLY_EXPECTED_FIELDS=Object.freeze(['audience','tenant','installation','device_id','environment','trust_domain','stream_id','case_id','claim_id','key_id',
  'realm_epoch','policy_epoch','device_epoch','case_epoch','local_consent_epoch','trust_digest','root_version','metadata_epoch','release_id','manifest_digest','target_code_seq','plan_id','plan_hash']);
export const APPLY_CAPABILITY_REVISION='sdc-release-apply-capabilities-v1';
export const APPLY_CONSENT_REVISION='sdc-release-apply-consent-v1';
export const APPLY_COMPLETION_TIMEOUT_MS=3600000;
export const APPLY_ERROR_CODES=Object.freeze(['NONE','PRECHECK_FAILED','START_WINDOW_EXPIRED','APPLY_FAILED','VERIFY_FAILED','RESULT_UNKNOWN']);
const V=Object.freeze({intent:'sdc.release.apply-intent.v1',approval:'sdc.release.apply-approval.v1',preview:'sdc.release.apply-consent-preview.v1',
  operation:'sdc.release.apply-operation.v1',receipt:'sdc.release.apply-local-change-receipt.v1',acceptance:'sdc.release.apply-acceptance.v1',
  admission:'sdc.release.apply-admission.v1',grant:'sdc.release.apply-execution-grant.v1',result:'sdc.release.apply-result.v1',binding:'sdc.release.apply-change-binding.v1',
  control:'sdc.release.apply-control.v1',admin:'sdc.release.apply-admin.v1',policy:'sdc.release.apply-policy.v1',state:'sdc.release.apply-state-witness.v1'});
export const APPLY_VERSIONS=V;
const COMMON=['product',...APPLY_EXPECTED_FIELDS,'capability_revision','consent_revision'];
const TIMES=['issued_at','not_before','expires_at'];
const INTENT=[...COMMON,'operation_id','type','purpose_code','requested_by','plan_report_id','plan_report_hash','window','canary_stage','completion_timeout_ms',...TIMES];
const APPROVAL=[...COMMON,'approval_id','intent_hash','approved_by','approval_kind',...TIMES,'approval_hash'];
const OP_ADDED=['intent_hash','approval_id','approval_hash','approved_by','change_consent_id','change_binding_hash','local_change_receipt_id','change_accept_id','preview_id','preview_payload_hash','local_change_receipt_hash','payload_hash'];
const PREVIEW=[...COMMON,'operation_id','preview_id','intent','approval','intent_hash','change_consent_id','change_binding_hash',...TIMES];
const BOUND=['operation_id','intent_hash','payload_hash','approval_hash','change_consent_id','change_binding_hash','local_change_receipt_id','change_accept_id','preview_id','preview_payload_hash','local_change_receipt_hash'];
const GRANT=[...COMMON,...BOUND,'grant_id','grant_request_id','receipt_id','admission_id','owner_generation','preflight_sha256','state_sha256',...TIMES];
const LOCAL_RECEIPT=[...COMMON,'operation_id','intent_hash','approval_hash','change_consent_id','change_binding_hash','preview_id','preview_payload_hash','local_change_receipt_id','change_accept_id','confirmed_at','expires_at','receipt_hash'];
const ACCEPTANCE=['accept_id','preview_id','operation_id','change_consent_id','change_binding_hash','local_change_receipt_id','preview_payload_hash','local_change_receipt_hash','state','accepted_at','expires_at'];
const ADMISSION=['admission_id','operation_id','payload_hash','receipt_id','owner_generation','admitted_at'];
const RESULT=['operation_id','payload_hash','receipt_id','grant_id','release_id','manifest_digest','target_code_seq','generated_at','start_receipt_id','started_at','installed_release_id','installed_code_seq','verified_at','readiness','error_code'];
const FACTS=['start_receipt_id','started_at','verified_at','installed_release_id','installed_code_seq'];
const PRECONDITIONS=['current_commit','hand_edited','installed_lock_sha256','free_bytes','platform','updater','installed_schema','backup_verified','backup_sha256','observed_at'];
const OWNER=['product','owner_id','owner_revision','owner_evidence_sha256'];
const REGISTRATION=['registration_id','product','tenant','installation','device_id','environment','claim_id','key_id','realm_epoch','policy_epoch','device_epoch','owner_id','owner_revision','capability_revision','verified_result_supported','device_evidence_sha256','not_before','expires_at'];
const CONTROLS=Object.freeze({
  plan_report:['report_id','case_id','local_planning_consent_id','state','plan'],
  preview:['preview_id','operation_id'],accept:['accept_id','preview_id','change_consent_id','change_binding_hash','local_change_receipt_id','preview_payload_hash','local_change_receipt_hash'],
  poll:['poll_id','case_id'],admit:['admission_id','operation_id','payload_hash','receipt_id','owner_generation'],
  grant:['grant_request_id','operation_id','payload_hash','receipt_id','admission_id','preconditions','state'],
  report:['report_id','operation_id','payload_hash','receipt_id','grant_id','sequence','state','observed_at','result'],
  status:['status_id','operation_id','payload_hash','receipt_id','report_id'],
});
const ADMIN=Object.freeze({propose:['proposal_id','operation_id','plan_report_id'],approve:['approval_id','operation_id','intent_hash'],revoke:['revoke_id','operation_id'],read:['case_id','device_id']});
export const APPLY_CONTROL_KINDS=Object.freeze(Object.keys(CONTROLS));
export const APPLY_ADMIN_KINDS=Object.freeze(Object.keys(ADMIN));
const HASH_FIELDS=['payload_hash','change_binding_hash','preview_payload_hash','local_change_receipt_hash','intent_hash'];
const encoder=new TextEncoder(),ZERO='0'.repeat(64);
const fail=(status=400,code='RELEASE_APPLY_INVALID_CONTRACT')=>{throw new HttpError(status,code);};
const check=ok=>{if(!ok)fail();};
const conflict=ok=>{if(!ok)fail(409,'RELEASE_APPLY_BINDING_CONFLICT');};
const stale=ok=>{if(!ok)fail(409,'RELEASE_PLAN_STALE');};
// Options objects are caller-owned too: null or a non-object is an invalid contract input, never a TypeError.
const opts=v=>{check(v===undefined||(v!==null&&typeof v==='object'&&!Array.isArray(v)));return v??{};};
const match=(v,re)=>typeof v==='string'&&re.test(v);
const hex=v=>match(v,/^[0-9a-f]{64}$/),token=v=>match(v,/^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/),slug=v=>match(v,/^[a-z0-9][a-z0-9_-]{0,63}$/);
const realm=v=>match(v,/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/),owner32=v=>match(v,/^[0-9a-f]{32}$/);
const integer=v=>Number.isSafeInteger(v)&&v>=0&&!Object.is(v,-0),positive=v=>integer(v)&&v>0,bool=v=>typeof v==='boolean';
const tuple=(v,n)=>Array.isArray(v)&&v.length===n&&v.every(integer);
const same=(a,b)=>canonical(a)===canonical(b);
const selected=(v,keys)=>Object.fromEntries(keys.map(key=>[key,v[key]]));
const closed=(v,names)=>{check(v!==null&&typeof v==='object'&&!Array.isArray(v));try{exactFields(v,names);}catch{fail();}};
const fields=(v,names)=>closed(v,['schema_version',...names]);
function input(value,limit=8192) {
  try {
    if(typeof value==='string'||value instanceof Uint8Array) {
      check((typeof value==='string'?encoder.encode(value).length:value.byteLength)<=limit);
      value=strictJSON(typeof value==='string'?value:new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(value));
    }
    const json=canonical(value);check(encoder.encode(json).length<=limit);return strictJSON(json);
  }catch{fail();}
}
// v1 is limited to the operator's own verification machine (design §1-5): customer tenants cannot be addressed at all.
function common(v) {
  check(v.product==='hermes-mcs'&&v.tenant==='self'&&slug(v.installation)&&uuid(v.device_id)&&match(v.environment,/^[a-z0-9_-]{1,32}$/));
  check(token(v.trust_domain)&&token(v.stream_id)&&uuid(v.case_id)&&match(v.audience,/^[A-Za-z0-9:_-]{1,100}$/)&&uuid(v.claim_id)&&uuid(v.key_id)&&realm(v.realm_epoch));
  for(const key of ['policy_epoch','device_epoch','case_epoch','local_consent_epoch','root_version','metadata_epoch','target_code_seq'])check(positive(v[key]));
  for(const key of ['trust_digest','release_id','manifest_digest','plan_hash'])check(hex(v[key]));
  check(uuid(v.plan_id)&&v.capability_revision===APPLY_CAPABILITY_REVISION&&v.consent_revision===APPLY_CONSENT_REVISION);
}
function lifetime(v,limit,options) {
  const{now=Date.now(),allowExpired=false,checkTime=true}=opts(options);
  check(bool(allowExpired)&&bool(checkTime));for(const key of TIMES)check(integer(v[key]));
  check(v.issued_at<=v.not_before&&v.not_before<v.expires_at&&v.expires_at-v.issued_at<=limit);
  if(checkTime){check(integer(now)&&v.not_before<=now);if(!allowExpired&&now>=v.expires_at)fail(409,'RELEASE_APPLY_EXPIRED');}
}
function windowShape(w) {closed(w,['starts_at','ends_at']);check(integer(w.starts_at)&&integer(w.ends_at)&&w.starts_at<w.ends_at);}
const intentFrom=v=>({schema_version:V.intent,...selected(v,INTENT)});
function intentCore(v,options) {
  common(v);check(uuid(v.operation_id)&&v.type==='release.apply'&&PURPOSE_CODES.includes(v.purpose_code)&&hex(v.requested_by));
  check(uuid(v.plan_report_id)&&hex(v.plan_report_hash)&&v.canary_stage==='self_test'&&v.completion_timeout_ms===APPLY_COMPLETION_TIMEOUT_MS);windowShape(v.window);
  lifetime(v,1800000,options);check(v.expires_at<=v.window.ends_at);
}
export function validateApplyIntent(value,options={}) {const v=input(value);fields(v,INTENT);check(v.schema_version===V.intent);intentCore(v,options);return v;}
export function validateApplyApproval(value,options={}) {
  const v=input(value);fields(v,APPROVAL);check(v.schema_version===V.approval);common(v);lifetime(v,1800000,options);
  check(uuid(v.approval_id)&&hex(v.intent_hash)&&hex(v.approved_by)&&hex(v.approval_hash)&&v.approval_kind==='individual');return v;
}
function approvalBinding(intent,approval) {
  for(const key of COMMON)conflict(same(intent[key],approval[key]));
  conflict(approval.issued_at>=intent.issued_at&&approval.not_before>=intent.not_before&&approval.expires_at<=intent.expires_at);
}
export function validateApplyPreview(value,options={}) {
  const v=input(value);fields(v,PREVIEW);check(v.schema_version===V.preview);common(v);lifetime(v,300000,options);
  check(uuid(v.operation_id)&&uuid(v.preview_id)&&uuid(v.change_consent_id)&&hex(v.intent_hash)&&hex(v.change_binding_hash));
  const intent=validateApplyIntent(v.intent,options),approval=validateApplyApproval(v.approval,options);approvalBinding(intent,approval);
  for(const key of COMMON)conflict(same(v[key],intent[key]));
  conflict(v.operation_id===intent.operation_id&&v.intent_hash===approval.intent_hash&&v.issued_at>=approval.issued_at&&v.not_before>=approval.not_before&&v.expires_at<=Math.min(intent.expires_at,approval.expires_at));return v;
}
export function validateApplyOperation(value,options={}) {
  const v=input(value);fields(v,[...INTENT,...OP_ADDED]);check(v.schema_version===V.operation);intentCore(v,options);
  for(const key of ['approval_id','change_consent_id','local_change_receipt_id','change_accept_id','preview_id'])check(uuid(v[key]));
  for(const key of ['intent_hash','approval_hash','approved_by','change_binding_hash','payload_hash','preview_payload_hash','local_change_receipt_hash'])check(hex(v[key]));return v;
}
export function validateApplyGrant(value,options={}) {
  const v=input(value);fields(v,GRANT);check(v.schema_version===V.grant);common(v);lifetime(v,30000,options);
  for(const key of ['operation_id','change_consent_id','local_change_receipt_id','change_accept_id','preview_id','grant_id','grant_request_id','receipt_id','admission_id'])check(uuid(v[key]));
  for(const key of ['intent_hash','payload_hash','approval_hash','change_binding_hash','preview_payload_hash','local_change_receipt_hash','preflight_sha256','state_sha256'])check(hex(v[key]));
  check(owner32(v.owner_generation));return v;
}
export function validateApplyLocalReceipt(value,options) {
  const{now=Date.now(),allowExpired=false,checkTime=true}=opts(options);
  const v=input(value);fields(v,LOCAL_RECEIPT);check(v.schema_version===V.receipt);common(v);
  for(const key of ['operation_id','change_consent_id','preview_id','local_change_receipt_id','change_accept_id'])check(uuid(v[key]));
  for(const key of ['intent_hash','approval_hash','change_binding_hash','preview_payload_hash','receipt_hash'])check(hex(v[key]));
  check(integer(v.confirmed_at)&&integer(v.expires_at)&&v.confirmed_at<v.expires_at&&bool(allowExpired)&&bool(checkTime));
  if(checkTime){check(integer(now)&&v.confirmed_at<=now);if(!allowExpired&&now>=v.expires_at)fail(409,'RELEASE_APPLY_EXPIRED');}return v;
}
export function validateApplyAcceptance(value,options) {
  const{now=Date.now(),allowExpired=false,checkTime=true}=opts(options);
  const v=input(value);fields(v,ACCEPTANCE);check(v.schema_version===V.acceptance&&v.state==='accepted'&&integer(v.accepted_at)&&positive(v.expires_at)&&v.accepted_at<v.expires_at);
  for(const key of ['accept_id','preview_id','operation_id','change_consent_id','local_change_receipt_id'])check(uuid(v[key]));
  check(hex(v.change_binding_hash)&&hex(v.preview_payload_hash)&&hex(v.local_change_receipt_hash)&&bool(allowExpired)&&bool(checkTime));
  if(checkTime){check(integer(now)&&v.accepted_at<=now);if(!allowExpired&&now>=v.expires_at)fail(409,'RELEASE_APPLY_EXPIRED');}return v;
}
export function validateApplyAdmission(value,options) {
  const{now=Date.now(),checkTime=true}=opts(options);
  const v=input(value);fields(v,ADMISSION);check(v.schema_version===V.admission);
  for(const key of ['admission_id','operation_id','receipt_id'])check(uuid(v[key]));check(hex(v.payload_hash)&&owner32(v.owner_generation)&&integer(v.admitted_at)&&bool(checkTime));
  if(checkTime)check(integer(now)&&v.admitted_at<=now);return v;
}
/** The success form only: every evidence field present and naming exactly the planned release. Not a native proof of start or health. */
export function completeApplyResult(v) {
  return v!==null&&typeof v==='object'&&!Array.isArray(v)&&v.error_code==='NONE'&&v.readiness==='ready'&&FACTS.every(key=>v[key]!==null)&&v.installed_release_id===v.release_id&&v.installed_code_seq===v.target_code_seq;
}
export function validateApplyResult(value,options) {
  const{now=Date.now(),checkTime=true}=opts(options);
  const v=input(value,16384);fields(v,RESULT);check(v.schema_version===V.result);
  for(const key of ['operation_id','receipt_id','grant_id'])check(uuid(v[key]));check(hex(v.payload_hash)&&hex(v.release_id)&&hex(v.manifest_digest)&&positive(v.target_code_seq));
  check(integer(v.generated_at)&&bool(checkTime));if(checkTime)check(integer(now)&&v.generated_at<=now);
  check(v.start_receipt_id===null||uuid(v.start_receipt_id));check((v.started_at===null)===(v.start_receipt_id===null));
  check((v.installed_release_id===null)===(v.installed_code_seq===null)&&(v.installed_release_id===null||hex(v.installed_release_id)&&positive(v.installed_code_seq)));
  let previous=0;
  for(const key of ['started_at','verified_at'])if(v[key]!==null){check(integer(v[key])&&previous<=v[key]&&v[key]<=v.generated_at);previous=v[key];}
  check(v.verified_at===null||v.started_at!==null);
  check(['unknown','ready','not_ready'].includes(v.readiness)&&APPLY_ERROR_CODES.includes(v.error_code));
  if(v.error_code==='NONE')check(completeApplyResult(v));
  // A definite pre-start failure carries no start evidence at all.
  if(['PRECHECK_FAILED','START_WINDOW_EXPIRED'].includes(v.error_code))check(v.started_at===null&&v.installed_release_id===null&&v.verified_at===null);
  return v;
}
/** Exact R5a Preconditions shape (the R5a validator keeps it internal to the plan). */
export function validateApplyPreconditions(value,options) {
  const{now}=opts(options);const c=input(value);closed(c,PRECONDITIONS);
  check(match(c.current_commit,/^[0-9a-f]{40}$/)&&bool(c.hand_edited)&&hex(c.installed_lock_sha256)&&integer(c.free_bytes)&&tuple(c.updater,3)&&positive(c.installed_schema));
  check(bool(c.backup_verified)&&hex(c.backup_sha256)&&integer(c.observed_at));
  closed(c.platform,['os','cpu','python']);check(slug(c.platform.os)&&slug(c.platform.cpu)&&tuple(c.platform.python,2));
  if(now!==undefined)check(integer(now));return c;
}
/** Closed request syntax only; the caller still needs current DB/owner authority, receipt CAS and the R5a plan validator. */
export function validateApplyControl(kind,value,options) {
  const{now=Date.now()}=opts(options);
  check(Object.hasOwn(CONTROLS,kind));const v=input(value,16384);fields(v,CONTROLS[kind]);check(v.schema_version===V.control);
  for(const key of CONTROLS[kind]){if(key.endsWith('_id'))check(uuid(v[key]));if(HASH_FIELDS.includes(key))check(hex(v[key]));}
  if(kind==='plan_report'){validateReleaseState(v.state);check(v.plan!==null&&typeof v.plan==='object'&&!Array.isArray(v.plan));}
  if(kind==='admit')check(owner32(v.owner_generation));
  if(kind==='grant'){validateApplyPreconditions(v.preconditions,{now});validateReleaseState(v.state);}
  if(kind==='report') {
    check(positive(v.sequence)&&['running','succeeded','failed','unknown'].includes(v.state)&&integer(v.observed_at)&&integer(now)&&v.observed_at<=now);
    if(v.result!==null) {
      const r=validateApplyResult(v.result,{now});
      conflict(r.operation_id===v.operation_id&&r.payload_hash===v.payload_hash&&r.receipt_id===v.receipt_id&&r.grant_id===v.grant_id&&r.generated_at===v.observed_at);
      if(r.error_code==='NONE')check(v.state==='succeeded');
    }
    if(v.state==='succeeded')check(v.result!==null&&completeApplyResult(v.result));
  }
  return v;
}
export function validateApplyAdmin(kind,value) {
  check(Object.hasOwn(ADMIN,kind));const v=input(value);fields(v,ADMIN[kind]);check(v.schema_version===V.admin);
  for(const key of ADMIN[kind]){if(key.endsWith('_id'))check(uuid(v[key]));if(key==='intent_hash')check(hex(v[key]));}return v;
}
/** External policy: one owner tuple and up to 16 self-tenant device registrations. Shape only; it attests nothing about the device. */
export function validateApplyPolicy(value) {
  const v=input(value,16384);fields(v,['policy_revision','owners','device_registrations']);check(v.schema_version===V.policy&&positive(v.policy_revision));
  check(Array.isArray(v.owners)&&v.owners.length<=1&&Array.isArray(v.device_registrations)&&v.device_registrations.length<=16);
  for(const o of v.owners){closed(o,OWNER);check(o.product==='hermes-mcs'&&o.owner_id==='mcs.updater'&&positive(o.owner_revision)&&hex(o.owner_evidence_sha256));}
  const devices=new Set(),ids=new Set();
  for(const r of v.device_registrations) {
    closed(r,REGISTRATION);check(r.product==='hermes-mcs'&&r.tenant==='self'&&slug(r.installation)&&uuid(r.device_id)&&match(r.environment,/^[a-z0-9_-]{1,32}$/));
    check(uuid(r.registration_id)&&uuid(r.claim_id)&&uuid(r.key_id)&&realm(r.realm_epoch)&&positive(r.policy_epoch)&&positive(r.device_epoch));
    check(r.capability_revision===APPLY_CAPABILITY_REVISION&&bool(r.verified_result_supported)&&hex(r.device_evidence_sha256)&&integer(r.not_before)&&integer(r.expires_at)&&r.not_before<r.expires_at);
    // A registration needs the registered owner; there is no owner-less device entry.
    check(v.owners.length===1&&r.owner_id===v.owners[0].owner_id&&r.owner_revision===v.owners[0].owner_revision);
    check(!devices.has(r.device_id)&&!ids.has(r.registration_id));devices.add(r.device_id);ids.add(r.registration_id);
  }
  return v;
}
export async function hashApplyIntent(value) {return digest(canonical(validateApplyIntent(value,{checkTime:false})));}
export async function hashApplyApproval(value) {const v=validateApplyApproval({...input(value),approval_hash:ZERO},{checkTime:false});delete v.approval_hash;return digest(canonical(v));}
function changeProjection(v) {return {schema_version:V.binding,intent_hash:v.intent_hash,approval_hash:v.approval?.approval_hash??v.approval_hash,change_consent_id:v.change_consent_id,claim_id:v.claim_id,key_id:v.key_id};}
export async function hashApplyChangeBinding(value) {
  const raw=input(value),v=raw?.schema_version===V.preview?validateApplyPreview({...raw,change_binding_hash:ZERO},{checkTime:false}):validateApplyOperation({...raw,change_binding_hash:ZERO},{checkTime:false});
  return digest(canonical(changeProjection(v)));
}
export async function hashApplyPayload(value) {const v=validateApplyOperation({...input(value),payload_hash:ZERO},{checkTime:false});delete v.payload_hash;return digest(canonical(v));}
export async function hashApplyPreview(value) {return digest(canonical(validateApplyPreview(value,{checkTime:false})));}
export async function hashApplyLocalReceipt(value) {const v=validateApplyLocalReceipt({...input(value),receipt_hash:ZERO},{checkTime:false});delete v.receipt_hash;return digest(canonical(v));}
export async function hashApplyState(value) {const v=validateReleaseState(value);return digest(canonical({schema_version:V.state,state:v}));}
export async function hashApplyReport(value,options) {const{now}=opts(options);return digest(canonical(validateApplyControl('report',value,{now})));}
export async function validateApplyTypedPayload(purpose,value,options={}) {
  if(purpose==='release-apply-operation') {
    const v=validateApplyOperation(value,options);conflict(v.intent_hash===await hashApplyIntent(intentFrom(v)));conflict(v.change_binding_hash===await hashApplyChangeBinding(v));conflict(v.payload_hash===await hashApplyPayload(v));return v;
  }
  if(purpose==='release-apply-consent-preview') {
    const v=validateApplyPreview(value,options);conflict(v.intent_hash===await hashApplyIntent(v.intent));conflict(v.approval.approval_hash===await hashApplyApproval(v.approval));conflict(v.change_binding_hash===await hashApplyChangeBinding(v));return v;
  }
  if(purpose==='release-apply-execution-grant')return validateApplyGrant(value,options);
  fail(400,'SUPPORT_SIGNATURE_PURPOSE_DENIED');
}
/** Pure cross-record binding only: actual DB permission, persisted human ACK and the owner's journal stay with the callers. */
export async function validateApplyAuthorization(options) {
  let{operation,approval,preview,localReceipt,acceptance,registration,expected,grant=null,admission=null,now=Date.now()}=opts(options);
  // Snapshot every caller record before the first asynchronous hash.
  operation=input(operation);approval=input(approval);preview=input(preview);localReceipt=input(localReceipt);acceptance=input(acceptance);registration=input(registration);expected=input(expected);
  if(grant!==null)grant=input(grant);if(admission!==null)admission=input(admission);
  check(registration!==null&&typeof registration==='object'&&!Array.isArray(registration));
  const op=await validateApplyTypedPayload('release-apply-operation',operation,{now}),p=await validateApplyTypedPayload('release-apply-consent-preview',preview,{now,allowExpired:true});
  const a=validateApplyApproval(approval,{now}),ack=validateApplyAcceptance(acceptance,{now}),local=validateApplyLocalReceipt(localReceipt,{now});
  const reg=validateApplyPolicy({schema_version:V.policy,policy_revision:1,owners:[{product:'hermes-mcs',owner_id:registration.owner_id,owner_revision:registration.owner_revision,owner_evidence_sha256:ZERO}],device_registrations:[registration]}).device_registrations[0];
  check(expected&&typeof expected==='object'&&!Array.isArray(expected)&&APPLY_EXPECTED_FIELDS.every(key=>Object.hasOwn(expected,key)));
  for(const [key,value] of Object.entries(expected))conflict(Object.hasOwn(op,key)&&same(op[key],value));
  conflict(same(intentFrom(op),p.intent)&&same(a,p.approval));approvalBinding(p.intent,a);
  conflict(op.intent_hash===a.intent_hash&&a.approval_hash===await hashApplyApproval(a)&&op.approval_id===a.approval_id&&op.approval_hash===a.approval_hash&&op.approved_by===a.approved_by);
  conflict(op.preview_id===p.preview_id&&op.change_consent_id===p.change_consent_id&&op.change_binding_hash===p.change_binding_hash);
  conflict(op.preview_payload_hash===await hashApplyPreview(p)&&op.local_change_receipt_hash===await hashApplyLocalReceipt(local)&&local.receipt_hash===op.local_change_receipt_hash);
  for(const key of [...COMMON,'operation_id','intent_hash','approval_hash','change_consent_id','change_binding_hash','preview_id','preview_payload_hash','local_change_receipt_id','change_accept_id'])conflict(same(op[key],local[key]));
  for(const [left,right] of [['change_accept_id','accept_id'],['preview_id','preview_id'],['operation_id','operation_id'],['change_consent_id','change_consent_id'],['change_binding_hash','change_binding_hash'],['local_change_receipt_id','local_change_receipt_id'],['preview_payload_hash','preview_payload_hash'],['local_change_receipt_hash','local_change_receipt_hash']])conflict(same(op[left],ack[right]));
  conflict(p.not_before<=local.confirmed_at&&local.confirmed_at<=ack.accepted_at&&ack.accepted_at<p.expires_at&&local.expires_at<=Math.min(op.expires_at,a.expires_at)&&ack.expires_at<=local.expires_at);
  for(const key of ['product','tenant','installation','device_id','environment','claim_id','key_id','realm_epoch','policy_epoch','device_epoch'])conflict(same(op[key],reg[key]));
  conflict(reg.not_before<=now&&now<reg.expires_at);
  let g=null,n=null;
  if(grant!==null) {
    g=validateApplyGrant(grant,{now});for(const key of [...COMMON,...BOUND])conflict(same(g[key],op[key]));
    const tracking=ack.accepted_at+op.completion_timeout_ms;check(integer(tracking));
    conflict(g.issued_at>=ack.accepted_at&&g.expires_at<=Math.min(op.expires_at,a.expires_at,ack.expires_at,reg.expires_at,tracking));
    n=validateApplyAdmission(admission,{now});
    conflict(n.operation_id===op.operation_id&&n.payload_hash===op.payload_hash&&n.admitted_at>=ack.accepted_at&&n.admitted_at<=g.issued_at);
    for(const key of ['receipt_id','admission_id','owner_generation'])conflict(g[key]===n[key]);
  }
  return {operation:op,approval:a,preview:p,localReceipt:local,acceptance:ack,registration:reg,grant:g,admission:n};
}
/**
 * Grant-time freshness (design §4 grant 6–7): the newly read preconditions and State must match the plan except observed_at and
 * free_bytes, and the R5a blockers must stay empty with them. Both are device declarations; this never proves the owner's journal.
 */
export async function validateApplyGrantWitness(options) {
  const{plan,attestation,trust,preconditions,state,now}=opts(options);
  check(integer(now));const c=validateApplyPreconditions(preconditions,{now}),s=validateReleaseState(state);
  check(attestation!==null&&typeof attestation==='object'&&!Array.isArray(attestation));
  check(trust!==null&&typeof trust==='object'&&!Array.isArray(trust)&&trust.policy!==null&&typeof trust.policy==='object'&&!Array.isArray(trust.policy));
  check(plan&&typeof plan==='object'&&plan.preconditions&&typeof plan.preconditions==='object');
  for(const key of PRECONDITIONS)if(key!=='observed_at'&&key!=='free_bytes')stale(same(c[key],plan.preconditions[key]));
  stale(c.observed_at<=now+trust.policy.max_clock_skew_ms&&now-c.observed_at<=trust.policy.preflight_ttl_ms);
  for(const key of [...RELEASE_EXPECTED_FIELDS,'tenant','installation','device_id','realm_epoch','trust_digest','root_version','metadata_epoch','highest_seen','installed','highest_installed'])stale(same(s[key],plan[key]));
  stale(s.unresolved===null);
  stale(releasePlanBlockers({...plan,preconditions:c},attestation,trust,s,{now}).length===0);
  return {preflight_sha256:await hashReleasePreconditions(c),state_sha256:await hashApplyState(s)};
}
/** Step 1 of report processing: the closed report bound to the stored O/G/N. Raises before any hold is considered. */
export async function validateApplyOutcome(report,options) {
  const{operation,grant,admission,now=Date.now()}=opts(options);
  const r=validateApplyControl('report',report,{now}),op=await validateApplyTypedPayload('release-apply-operation',operation,{now,allowExpired:true});
  const g=validateApplyGrant(grant,{now,allowExpired:true}),n=validateApplyAdmission(admission,{now});
  for(const key of [...COMMON,...BOUND])conflict(same(g[key],op[key]));for(const key of ['receipt_id','admission_id','owner_generation'])conflict(g[key]===n[key]);
  // Self-contained O/G/N binding: the admission names this operation and was made before the grant.
  conflict(n.operation_id===op.operation_id&&n.payload_hash===op.payload_hash&&n.admitted_at<=g.issued_at);
  conflict(r.operation_id===op.operation_id&&r.payload_hash===op.payload_hash&&r.receipt_id===g.receipt_id&&r.grant_id===g.grant_id);
  if(r.result!==null) {
    conflict(r.result.release_id===op.release_id&&r.result.manifest_digest===op.manifest_digest&&r.result.target_code_seq===op.target_code_seq);
    if(r.result.started_at!==null)conflict(g.not_before<=r.result.started_at&&r.result.started_at<g.expires_at);
  }
  return r;
}
const NEXT=Object.freeze({none:['running','unknown','failed','succeeded'],running:['running','unknown','failed','succeeded'],unknown:['unknown','failed','succeeded'],succeeded:[],failed:[]});
const held=()=>{const e=new HttpError(409,'RELEASE_APPLY_REPORT_CONFLICT');e.hold=true;throw e;};
/**
 * Steps 2–4 (design §6, C1): known facts (null = not yet known), adopted state from the registration capability, then the
 * sequence decision. A conflict raises with error.hold=true; the caller stores the hold in the same batch.
 * stored.released_prestart is the persisted terminal evidence that the slot was freed as a definite pre-start failure:
 * a start fact arriving later, in any sequence, contradicts it and is a hold (the freed slot is never taken back).
 */
export function decideApplyReport(options) {
  const{report,reportHash,stored,verifiedResultSupported}=opts(options);
  check(report!==null&&typeof report==='object'&&!Array.isArray(report)&&positive(report.sequence)&&['running','succeeded','failed','unknown'].includes(report.state)&&(report.result===null||report.result!==null&&typeof report.result==='object'&&!Array.isArray(report.result)));
  check(hex(reportHash)&&bool(verifiedResultSupported)&&stored!==null&&typeof stored==='object'&&!Array.isArray(stored));
  const releasedPrestart=stored.released_prestart??false;check(bool(releasedPrestart));
  const facts={...Object.fromEntries(FACTS.map(k=>[k,null])),...(stored.facts??{})},latest=stored.latest??null,r=report.result;
  for(const key of FACTS) {
    const value=r?r[key]:null;
    if(value===null)continue;
    if(facts[key]===null)facts[key]=value;else if(facts[key]!==value)held();
  }
  if(releasedPrestart&&FACTS.some(key=>facts[key]!==null))held();
  const adopted=report.state==='succeeded'?(verifiedResultSupported?'succeeded':'unknown'):report.state;
  if(latest) {
    check(positive(latest.sequence)&&hex(latest.hash)&&Object.hasOwn(NEXT,latest.adopted)&&latest.adopted!=='none');
    if(report.sequence===latest.sequence){if(reportHash!==latest.hash)held();return {disposition:'duplicate',adopted:latest.adopted,reported:report.state,facts,releaseSlot:false};}
    if(report.sequence<latest.sequence)return {disposition:'history',adopted:latest.adopted,reported:report.state,facts,releaseSlot:false};
  }
  const from=latest?.adopted??'none';if(!NEXT[from].includes(adopted))held();
  // A definite pre-start failure needs every known fact still null: any earlier start or install evidence keeps the slot.
  const prestart=adopted==='failed'&&['PRECHECK_FAILED','START_WINDOW_EXPIRED'].includes(r?.error_code)&&FACTS.every(key=>facts[key]===null);
  return {disposition:'advanced',adopted,reported:report.state,facts,releaseSlot:adopted==='succeeded'||prestart,releasedPrestart:prestart};
}
