import { HttpError, exactFields, strictJSON, digest } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { canonical, PURPOSE_CODES } from './contracts.js';
import { validateRestartPreflight } from './restart-contracts.js';

export const RESTART_PURPOSES=Object.freeze(['restart-operation','restart-execution-grant','restart-consent-preview']);
export const RESTART_EXPECTED_FIELDS=Object.freeze(['audience','tenant','installation','device_id','environment','case_id','claim_id','key_id','realm_epoch','policy_epoch','device_epoch','case_epoch','local_consent_epoch','service_revision','params']);
const COMMON=['product',...RESTART_EXPECTED_FIELDS,'capability_revision','consent_revision'];
const SCOPE=['tenant','installation','device_id','environment','case_id'];
const EPOCHS=['realm_epoch','policy_epoch','device_epoch','case_epoch','local_consent_epoch','service_revision'];
const TIMES=['issued_at','not_before','expires_at'];
const INTENT=[...COMMON,'operation_id','type','purpose_code','requested_by','inspection_id','inspection_hash','completion_timeout_ms',...TIMES];
const APPROVAL=[...COMMON,'approval_id','intent_hash','approved_by','approval_kind',...TIMES,'approval_hash'];
const OP_ADDED=['intent_hash','approval_id','approval_hash','approved_by','change_consent_id','change_binding_hash','local_change_receipt_id','change_accept_id','preview_id','preview_payload_hash','local_change_receipt_hash','payload_hash'];
const PREVIEW=[...COMMON,'operation_id','preview_id','intent','approval','intent_hash','change_consent_id','change_binding_hash',...TIMES];
const GRANT=[...COMMON,'operation_id','intent_hash','payload_hash','approval_hash','change_consent_id','change_binding_hash','local_change_receipt_id','change_accept_id','preview_id','preview_payload_hash','local_change_receipt_hash','grant_id','grant_request_id','receipt_id','admission_id','owner_generation',...TIMES];
const PREFLIGHT=['schema_version','product',...SCOPE,'service_id','runtime_generation','started_at','observed_at','owner_alive','update_in_progress','command_intake_in_progress','restarting'];
const REGISTRATION=['product','tenant','installation','device_id','environment','service_id','effects_profile','service_revision','state','realm_epoch','policy_epoch','device_epoch','causal_evidence_supported','not_before','expires_at'];
const RESULT=['operation_id','payload_hash','receipt_id','grant_id','service_revision','params','generated_at','start_receipt_id','started_at','drain_completed_at','old_owner_exit_at','handoff_receipt_id','handoff_parent_receipt_id','successor_runtime_generation','supervisor_launch_id','successor_launch_id','ready_observed_at','readiness','error_code'];
const ACCEPTANCE=['accept_id','preview_id','operation_id','change_consent_id','change_binding_hash','local_change_receipt_id','preview_payload_hash','local_change_receipt_hash','state','accepted_at','expires_at'];
const LOCAL_RECEIPT=[...COMMON,'operation_id','intent_hash','approval_hash','change_consent_id','change_binding_hash','preview_id','preview_payload_hash','local_change_receipt_id','change_accept_id','confirmed_at','expires_at','receipt_hash'];
const CONTROLS=Object.freeze({
  inspection:['inspection_id','case_id','service_revision','local_planning_consent_id','preflight'],
  preview:['preview_id','operation_id'],accept:['accept_id','preview_id','change_consent_id','change_binding_hash','local_change_receipt_id','preview_payload_hash','local_change_receipt_hash'],
  poll:['poll_id','case_id'],admit:['admission_id','operation_id','payload_hash','receipt_id','owner_generation'],
  grant:['grant_request_id','operation_id','payload_hash','receipt_id','admission_id','preflight'],
  report:['report_id','operation_id','payload_hash','receipt_id','state_revision','state','observed_at','result'],
  status:['status_id','operation_id','payload_hash','receipt_id','report_id'],
});
const encoder=new TextEncoder(),ZERO='0'.repeat(64);
const fail=(status=400,code='SUPPORT_INVALID_RESTART_CONTRACT')=>{throw new HttpError(status,code);};
const check=ok=>{if(!ok)fail();};
const conflict=ok=>{if(!ok)fail(409,'SUPPORT_RESTART_BINDING_CONFLICT');};
const match=(v,re)=>typeof v==='string'&&re.test(v);
const hex=v=>match(v,/^[0-9a-f]{64}$/);
const integer=v=>Number.isSafeInteger(v)&&v>=0&&!Object.is(v,-0);
const positive=v=>integer(v)&&v>0;
const generation=v=>match(v,/^[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}$/);
const same=(a,b)=>canonical(a)===canonical(b);
const fields=(v,names)=>{try{exactFields(v,['schema_version',...names]);}catch{fail();}};
function input(value,limit=8192) {
  try {
    if(typeof value==='string'||value instanceof Uint8Array) {
      check((typeof value==='string'?encoder.encode(value).length:value.byteLength)<=limit);
      value=strictJSON(typeof value==='string'?value:new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(value));
    }
    const json=canonical(value);check(json.length<=limit);return strictJSON(json);
  }catch{fail();}
}
function scope(v,caseRequired=true) {
  for(const key of ['tenant','installation'])check(match(v[key],/^[a-z0-9][a-z0-9_-]{0,63}$/));
  check(uuid(v.device_id)&&match(v.environment,/^[a-z0-9_-]{1,32}$/));if(caseRequired)check(uuid(v.case_id));
}
function params(v) {
  try{exactFields(v,['service_id','expected_runtime_generation','effects_profile']);}catch{fail();}
  check(v.service_id==='mcs.standalone'&&v.effects_profile==='mcs.standalone.restart.v1'&&generation(v.expected_runtime_generation));
}
function common(v) {
  scope(v);params(v.params);
  check(v.product==='hermes-mcs'&&match(v.audience,/^[A-Za-z0-9:_-]{1,100}$/)&&uuid(v.claim_id)&&uuid(v.key_id));
  check(match(v.realm_epoch,/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/));
  for(const key of EPOCHS.slice(1))check(positive(v[key]));
  check(v.capability_revision==='sdc-support-restart-capabilities-v1'&&v.consent_revision==='sdc-support-restart-consent-v1');
}
function lifetime(v,limit,{now=Date.now(),allowExpired=false,checkTime=true}={}) {
  check(typeof allowExpired==='boolean'&&typeof checkTime==='boolean');
  for(const key of TIMES)check(integer(v[key]));
  check(v.issued_at<=v.not_before&&v.not_before<v.expires_at&&v.expires_at-v.issued_at<=limit);
  if(checkTime){check(integer(now)&&v.not_before<=now);if(!allowExpired&&now>=v.expires_at)fail(409,'SUPPORT_RESTART_EXPIRED');}
}
const selected=(v,keys)=>Object.fromEntries(keys.map(key=>[key,v[key]]));
const intentFrom=v=>({schema_version:'sdc.support.restart-intent.v1',...selected(v,INTENT)});
function intentCore(v,options) {
  common(v);check(uuid(v.operation_id)&&v.type==='service.restart'&&PURPOSE_CODES.includes(v.purpose_code)&&hex(v.requested_by));
  check(uuid(v.inspection_id)&&hex(v.inspection_hash)&&v.completion_timeout_ms===900000);lifetime(v,1800000,options);
}
export function validateRestartIntent(value,options={}) {
  const v=input(value);fields(v,INTENT);check(v.schema_version==='sdc.support.restart-intent.v1');intentCore(v,options);return v;
}
export function validateRestartApproval(value,options={}) {
  const v=input(value);fields(v,APPROVAL);check(v.schema_version==='sdc.support.restart-approval.v1');common(v);lifetime(v,1800000,options);
  check(uuid(v.approval_id)&&hex(v.intent_hash)&&hex(v.approved_by)&&hex(v.approval_hash)&&v.approval_kind==='individual');return v;
}
function approvalBinding(intent,approval) {
  for(const key of COMMON)conflict(same(intent[key],approval[key]));
  conflict(approval.issued_at>=intent.issued_at&&approval.not_before>=intent.not_before&&approval.expires_at<=intent.expires_at);
}
export function validateRestartPreview(value,options={}) {
  const v=input(value);fields(v,PREVIEW);check(v.schema_version==='sdc.support.restart-consent-preview.v1');common(v);lifetime(v,300000,options);
  check(uuid(v.operation_id)&&uuid(v.preview_id)&&uuid(v.change_consent_id)&&hex(v.intent_hash)&&hex(v.change_binding_hash));
  const intent=validateRestartIntent(v.intent,options),approval=validateRestartApproval(v.approval,options);approvalBinding(intent,approval);
  for(const key of COMMON)conflict(same(v[key],intent[key]));
  conflict(v.operation_id===intent.operation_id&&v.intent_hash===approval.intent_hash&&v.issued_at>=approval.issued_at&&v.not_before>=approval.not_before&&v.expires_at<=Math.min(intent.expires_at,approval.expires_at));return v;
}
export function validateRestartOperation(value,options={}) {
  const v=input(value);fields(v,[...INTENT,...OP_ADDED]);check(v.schema_version==='sdc.support.restart-operation.v1');intentCore(v,options);
  for(const key of ['approval_id','change_consent_id','local_change_receipt_id','change_accept_id','preview_id'])check(uuid(v[key]));
  for(const key of ['intent_hash','approval_hash','approved_by','change_binding_hash','payload_hash','preview_payload_hash','local_change_receipt_hash'])check(hex(v[key]));return v;
}
export function validateRestartGrant(value,options={}) {
  const v=input(value);fields(v,GRANT);check(v.schema_version==='sdc.support.restart-execution-grant.v1');common(v);lifetime(v,30000,options);
  for(const key of ['operation_id','change_consent_id','local_change_receipt_id','change_accept_id','preview_id','grant_id','grant_request_id','receipt_id','admission_id'])check(uuid(v[key]));
  for(const key of ['intent_hash','payload_hash','approval_hash','change_binding_hash','preview_payload_hash','local_change_receipt_hash'])check(hex(v[key]));check(match(v.owner_generation,/^[0-9a-f]{32}$/));return v;
}
export function validateRestartRegistration(value,{now=Date.now(),allowExpired=false,checkTime=true}={}) {
  const v=input(value);fields(v,REGISTRATION);check(v.schema_version==='sdc.support.restart-registration.v1');scope(v,false);
  check(v.product==='hermes-mcs'&&v.service_id==='mcs.standalone'&&v.effects_profile==='mcs.standalone.restart.v1'&&['active','revoked'].includes(v.state)&&typeof v.causal_evidence_supported==='boolean');
  check(positive(v.service_revision)&&positive(v.policy_epoch)&&positive(v.device_epoch)&&match(v.realm_epoch,/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/));
  check(integer(v.not_before)&&integer(v.expires_at)&&v.not_before<v.expires_at&&typeof allowExpired==='boolean'&&typeof checkTime==='boolean');
  if(checkTime){check(integer(now)&&v.not_before<=now);if(!allowExpired&&now>=v.expires_at)fail(409,'SUPPORT_RESTART_EXPIRED');}return v;
}
export function validateRestartAcceptance(value,{now=Date.now(),allowExpired=false,checkTime=true}={}) {
  const v=input(value);fields(v,ACCEPTANCE);check(v.schema_version==='sdc.support.restart-acceptance.v1'&&v.state==='accepted'&&integer(v.accepted_at)&&positive(v.expires_at)&&v.accepted_at<v.expires_at);
  for(const key of ['accept_id','preview_id','operation_id','change_consent_id','local_change_receipt_id'])check(uuid(v[key]));check(hex(v.change_binding_hash)&&hex(v.preview_payload_hash)&&hex(v.local_change_receipt_hash)&&typeof allowExpired==='boolean'&&typeof checkTime==='boolean');
  if(checkTime){check(integer(now)&&v.accepted_at<=now);if(!allowExpired&&now>=v.expires_at)fail(409,'SUPPORT_RESTART_EXPIRED');}return v;
}
function completeResult(v) {
  return v.error_code==='NONE'&&v.readiness==='ready'&&['start_receipt_id','started_at','drain_completed_at','old_owner_exit_at','handoff_receipt_id','handoff_parent_receipt_id','successor_runtime_generation','supervisor_launch_id','successor_launch_id','ready_observed_at'].every(key=>v[key]!==null);
}
export function validateRestartLocalReceipt(value,{now=Date.now(),allowExpired=false,checkTime=true}={}) {
  const v=input(value);fields(v,LOCAL_RECEIPT);check(v.schema_version==='sdc.support.restart-local-change-receipt.v1');common(v);
  for(const key of ['operation_id','change_consent_id','preview_id','local_change_receipt_id','change_accept_id'])check(uuid(v[key]));
  for(const key of ['intent_hash','approval_hash','change_binding_hash','preview_payload_hash','receipt_hash'])check(hex(v[key]));
  check(integer(v.confirmed_at)&&integer(v.expires_at)&&v.confirmed_at<v.expires_at&&typeof allowExpired==='boolean'&&typeof checkTime==='boolean');
  if(checkTime){check(integer(now)&&v.confirmed_at<=now);if(!allowExpired&&now>=v.expires_at)fail(409,'SUPPORT_RESTART_EXPIRED');}return v;
}
export function validateRestartResult(value,{now=Date.now(),checkTime=true}={}) {
  const v=input(value,16384);fields(v,RESULT);check(v.schema_version==='sdc.support.restart-result.v1'&&uuid(v.operation_id)&&hex(v.payload_hash)&&uuid(v.receipt_id)&&uuid(v.grant_id)&&positive(v.service_revision));params(v.params);
  check(integer(v.generated_at)&&typeof checkTime==='boolean');if(checkTime)check(integer(now)&&v.generated_at<=now);
  for(const key of ['start_receipt_id','handoff_receipt_id','handoff_parent_receipt_id','supervisor_launch_id','successor_launch_id'])check(v[key]===null||uuid(v[key]));
  let previous=0;
  for(const key of ['started_at','drain_completed_at','old_owner_exit_at','ready_observed_at'])if(v[key]!==null){check(integer(v[key])&&previous<=v[key]&&v[key]<=v.generated_at);previous=v[key];}
  // started_atとstart_receipt_idは組で存在する(片方のみ受理しない)。
  check((v.started_at===null)===(v.start_receipt_id===null));
  check(v.successor_runtime_generation===null||generation(v.successor_runtime_generation)&&v.successor_runtime_generation!==v.params.expected_runtime_generation);
  check((v.handoff_receipt_id===null)===(v.handoff_parent_receipt_id===null));
  if(v.handoff_receipt_id!==null)check(v.handoff_parent_receipt_id===v.start_receipt_id&&v.successor_runtime_generation!==null);
  if(v.successor_launch_id!==null)check(v.supervisor_launch_id===v.successor_launch_id&&v.successor_runtime_generation!==null);
  check(v.ready_observed_at===null||v.successor_runtime_generation!==null);
  check(['unknown','ready','not_ready'].includes(v.readiness)&&['NONE','IN_PROGRESS','PRECHECK_FAILED','START_WINDOW_EXPIRED','DRAIN_INCOMPLETE','HANDOFF_UNKNOWN','READINESS_FAILED','RESULT_UNKNOWN'].includes(v.error_code));
  if(v.error_code==='NONE')check(completeResult(v));return v;
}
function preflightShape(value,now) {
  const v=input(value);try{exactFields(v,PREFLIGHT);}catch{fail();}scope(v);
  check(v.schema_version==='sdc.support.restart-preflight.v1'&&v.product==='hermes-mcs'&&v.service_id==='mcs.standalone'&&generation(v.runtime_generation));
  check(integer(v.started_at)&&integer(v.observed_at)&&integer(now)&&v.started_at<=v.observed_at&&v.observed_at<=now&&now-v.observed_at<=15000);
  for(const key of ['owner_alive','update_in_progress','command_intake_in_progress','restarting'])check(typeof v[key]==='boolean');return v;
}
/** Closed request syntax only; caller still needs independent current DB/owner authority and receipt CAS. */
export function validateRestartControl(kind,value,{now=Date.now()}={}) {
  check(Object.hasOwn(CONTROLS,kind));const v=input(value,16384);fields(v,CONTROLS[kind]);check(v.schema_version==='sdc.support.restart-control.v1');
  for(const key of CONTROLS[kind]) {
    if(key.endsWith('_id'))check(uuid(v[key]));
    if(['payload_hash','change_binding_hash','preview_payload_hash','local_change_receipt_hash'].includes(key))check(hex(v[key]));
  }
  if(kind==='inspection'||kind==='grant')preflightShape(v.preflight,now);
  if(kind==='inspection'){check(positive(v.service_revision));conflict(v.case_id===v.preflight.case_id);}
  if(kind==='admit')check(match(v.owner_generation,/^[0-9a-f]{32}$/));
  if(kind==='report') {
    check(positive(v.state_revision)&&['running','succeeded','failed','unknown'].includes(v.state)&&integer(v.observed_at)&&integer(now)&&v.observed_at<=now);
    if(v.result!==null) {
      const result=validateRestartResult(v.result,{now});conflict(result.operation_id===v.operation_id&&result.payload_hash===v.payload_hash&&result.receipt_id===v.receipt_id&&result.generated_at===v.observed_at);
      if(result.error_code==='NONE')check(v.state==='succeeded');
    }
    if(v.state==='succeeded')check(v.result!==null&&completeResult(v.result));
  }return v;
}
export async function hashRestartIntent(value) {const v=validateRestartIntent(value,{checkTime:false});return digest(canonical(v));}
export async function hashRestartApproval(value) {const v=validateRestartApproval({...input(value),approval_hash:ZERO},{checkTime:false});delete v.approval_hash;return digest(canonical(v));}
function changeProjection(v) {return {schema_version:'sdc.support.restart-change-binding.v1',intent_hash:v.intent_hash,approval_hash:v.approval?.approval_hash??v.approval_hash,change_consent_id:v.change_consent_id,claim_id:v.claim_id,key_id:v.key_id};}
export async function hashRestartChangeBinding(value) {
  const raw=input(value),v=raw.schema_version==='sdc.support.restart-consent-preview.v1'?validateRestartPreview({...raw,change_binding_hash:ZERO},{checkTime:false}):validateRestartOperation({...raw,change_binding_hash:ZERO},{checkTime:false});
  return digest(canonical(changeProjection(v)));
}
export async function hashRestartPayload(value) {const v=validateRestartOperation({...input(value),payload_hash:ZERO},{checkTime:false});delete v.payload_hash;return digest(canonical(v));}
export async function hashRestartPreview(value) {return digest(canonical(validateRestartPreview(value,{checkTime:false})));}
export async function hashRestartLocalReceipt(value) {const v=validateRestartLocalReceipt({...input(value),receipt_hash:ZERO},{checkTime:false});delete v.receipt_hash;return digest(canonical(v));}
export async function validateRestartTypedPayload(purpose,value,options={}) {
  if(purpose==='restart-operation') {
    const v=validateRestartOperation(value,options);conflict(v.intent_hash===await hashRestartIntent(intentFrom(v)));conflict(v.change_binding_hash===await hashRestartChangeBinding(v));conflict(v.payload_hash===await hashRestartPayload(v));return v;
  }
  if(purpose==='restart-consent-preview') {
    const v=validateRestartPreview(value,options);conflict(v.intent_hash===await hashRestartIntent(v.intent));conflict(v.approval.approval_hash===await hashRestartApproval(v.approval));conflict(v.change_binding_hash===await hashRestartChangeBinding(v));return v;
  }
  if(purpose==='restart-execution-grant')return validateRestartGrant(value,options);
  fail(400,'SUPPORT_SIGNATURE_PURPOSE_DENIED');
}
/** Pure cross-record binding only: actual DB permission, persisted human ACK and trusted owner provenance stay with the callers. */
export async function validateRestartAuthorization({operation,approval,preview,localReceipt,acceptance,registration,preflight,expected,grant=null,admission=null,now=Date.now()}={}) {
  // Snapshot every caller record before the first asynchronous hash, including independent local authority.
  operation=input(operation);approval=input(approval);preview=input(preview);localReceipt=input(localReceipt);acceptance=input(acceptance);
  registration=input(registration);preflight=input(preflight);expected=input(expected);if(grant!==null)grant=input(grant);if(admission!==null)admission=input(admission);
  const op=await validateRestartTypedPayload('restart-operation',operation,{now}),p=await validateRestartTypedPayload('restart-consent-preview',preview,{now,allowExpired:true}),a=validateRestartApproval(approval,{now}),ack=validateRestartAcceptance(acceptance,{now}),localChange=validateRestartLocalReceipt(localReceipt,{now}),reg=validateRestartRegistration(registration,{now}),e=input(expected);
  check(e&&typeof e==='object'&&!Array.isArray(e)&&RESTART_EXPECTED_FIELDS.every(key=>Object.hasOwn(e,key)));
  for(const [key,value]of Object.entries(e))conflict(Object.hasOwn(op,key)&&same(op[key],value));
  conflict(same(intentFrom(op),p.intent)&&same(a,p.approval));approvalBinding(p.intent,a);
  conflict(op.intent_hash===a.intent_hash&&a.approval_hash===await hashRestartApproval(a)&&op.approval_id===a.approval_id&&op.approval_hash===a.approval_hash&&op.approved_by===a.approved_by);
  conflict(op.preview_id===p.preview_id&&op.change_consent_id===p.change_consent_id&&op.change_binding_hash===p.change_binding_hash);
  conflict(op.preview_payload_hash===await hashRestartPreview(p)&&op.local_change_receipt_hash===await hashRestartLocalReceipt(localChange)&&localChange.receipt_hash===op.local_change_receipt_hash);
  for(const key of [...COMMON,'operation_id','intent_hash','approval_hash','change_consent_id','change_binding_hash','preview_id','preview_payload_hash','local_change_receipt_id','change_accept_id'])conflict(same(op[key],localChange[key]));
  for(const [left,right]of [['change_accept_id','accept_id'],['preview_id','preview_id'],['operation_id','operation_id'],['change_consent_id','change_consent_id'],['change_binding_hash','change_binding_hash'],['local_change_receipt_id','local_change_receipt_id'],['preview_payload_hash','preview_payload_hash'],['local_change_receipt_hash','local_change_receipt_hash']])conflict(same(op[left],ack[right]));
  conflict(p.not_before<=localChange.confirmed_at&&localChange.confirmed_at<=ack.accepted_at&&ack.accepted_at<p.expires_at&&localChange.expires_at<=Math.min(op.expires_at,a.expires_at)&&ack.expires_at<=localChange.expires_at);
  conflict(reg.state==='active');for(const key of ['product','tenant','installation','device_id','environment','realm_epoch','policy_epoch','device_epoch','service_revision'])conflict(same(op[key],reg[key]));
  conflict(reg.service_id===op.params.service_id&&reg.effects_profile===op.params.effects_profile);
  const plan={schema_version:'sdc.support.restart-plan.v1',product:op.product,...selected(op,SCOPE),type:'service.restart',params:op.params};
  const witness=validateRestartPreflight(preflight,{now,expected:selected(e,SCOPE),plan});
  let g=null;
  if(grant!==null) {
    g=validateRestartGrant(grant,{now});for(const key of [...COMMON,'operation_id','intent_hash','payload_hash','approval_hash','change_consent_id','change_binding_hash','local_change_receipt_id','change_accept_id','preview_id','preview_payload_hash','local_change_receipt_hash'])conflict(same(g[key],op[key]));
    const trackingDeadline=ack.accepted_at+op.completion_timeout_ms;check(integer(trackingDeadline));
    conflict(g.issued_at>=ack.accepted_at&&g.expires_at<=Math.min(op.expires_at,a.expires_at,ack.expires_at,reg.expires_at,trackingDeadline));
    const local=input(admission);try{exactFields(local,['receipt_id','admission_id','owner_generation']);}catch{fail();}
    check(uuid(local.receipt_id)&&uuid(local.admission_id)&&match(local.owner_generation,/^[0-9a-f]{32}$/));
    for(const key of ['receipt_id','admission_id','owner_generation'])conflict(g[key]===local[key]);
  }
  return {operation:op,approval:a,preview:p,localReceipt:localChange,acceptance:ack,registration:reg,preflight:witness,grant:g};
}
/** Result structure/bindings are not native causal proof; the registered product owner must validate its actual supervisor witnesses. */
export async function validateRestartOutcome(value,{operation,grant,registration,admission,now=Date.now()}={}) {
  operation=input(operation);grant=input(grant);registration=input(registration);admission=input(admission);
  const result=validateRestartResult(value,{now}),op=await validateRestartTypedPayload('restart-operation',operation,{now,allowExpired:true}),g=validateRestartGrant(grant,{now,allowExpired:true}),reg=validateRestartRegistration(registration,{now,allowExpired:true}),local=input(admission);
  try{exactFields(local,['receipt_id','admission_id','owner_generation']);}catch{fail();}
  check(uuid(local.receipt_id)&&uuid(local.admission_id)&&match(local.owner_generation,/^[0-9a-f]{32}$/));
  for(const key of [...COMMON,'operation_id','intent_hash','payload_hash','approval_hash','change_consent_id','change_binding_hash','local_change_receipt_id','change_accept_id','preview_id','preview_payload_hash','local_change_receipt_hash'])conflict(same(g[key],op[key]));
  for(const key of ['receipt_id','admission_id','owner_generation'])conflict(g[key]===local[key]);
  conflict(result.operation_id===op.operation_id&&result.payload_hash===op.payload_hash&&result.receipt_id===g.receipt_id&&result.grant_id===g.grant_id&&result.service_revision===op.service_revision&&same(result.params,op.params));
  if(completeResult(result)) {
    conflict(reg.causal_evidence_supported&&reg.state==='active'&&reg.not_before<=now&&now<reg.expires_at);
    for(const key of ['product','tenant','installation','device_id','environment','realm_epoch','policy_epoch','device_epoch','service_revision'])conflict(same(op[key],reg[key]));
    conflict(reg.service_id===op.params.service_id&&reg.effects_profile===op.params.effects_profile&&g.not_before<=result.started_at&&result.started_at<g.expires_at);
  }
  return result;
}
