import { HttpError, exactFields, strictJSON, digest } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { canonical } from './contracts.js';

// Typed evidence only. Authentication, current authority, durable storage and actual owner effects remain caller responsibilities.
export const CONFIG_PURPOSES=Object.freeze(['config-consent-preview','config-operation','config-execution-grant']);
export const CONFIG_EXPECTED_FIELDS=Object.freeze(['audience','tenant','installation','device_id','environment','case_id','claim_id','key_id','realm_epoch','policy_epoch','device_epoch','case_epoch','local_consent_epoch','config_profile_id','base_revision']);
export const CONFIG_LIMITS=Object.freeze({preview_ttl_ms:300000,grant_ttl_ms:30000,effect_max_ms:1800000,effect_min_ms:60000,changes:1,observed_future_ms:300000,case_operations:20});
export const CONFIG_PROFILES=Object.freeze([Object.freeze({config_profile_id:'support-poll',keys:Object.freeze([Object.freeze({key:'poll_interval_seconds',type:'integer',values:Object.freeze([30,60])})]),side_effects:'support_poll_interval_only',restart_required:false,owner_id:'mcs.support-profile',recovery:'own_generation_only',max_effect_ms:1800000,registered:false})]);
export const CONFIG_STATES=Object.freeze(['proposed','approved','queued','locally_admitted','grant_consumed','applying','applied','verified','failed','unknown','restore_pending','restored','restore_conflict','restore_unknown','expired','canceled']);
export const CONFIG_ERROR_CODES=Object.freeze(['IN_PROGRESS','APPLIED','VERIFIED','BASE_REVISION_CONFLICT','LOCAL_PERMISSION_DENIED','PREWRITE_FAILED','APPLY_OUTCOME_UNKNOWN','RESTORE_PENDING','RESTORED','RESTORE_CONFLICT','RESTORE_OUTCOME_UNKNOWN','RESTORE_PREWRITE_FAILED']);
const SCOPE=['tenant','installation','device_id','environment','case_id'],TIMES=['issued_at','not_before','expires_at'];
const COMMON=['product',...CONFIG_EXPECTED_FIELDS,'operation_id','changes','effect_expires_at'];
const INTENT=[...COMMON,'proposal_id','excerpt_transfer_id','excerpt_sha256','restore','requested_by','issued_at'];
const APPROVAL=['operation_id','proposal_id','intent_hash','approval_id','approved_by','effect_expires_at',...TIMES,'approval_hash'];
const SIGNED={
  'config-consent-preview':[...COMMON,'proposal_id','preview_id','intent_hash','approval_hash','requested_by','approved_by',...TIMES],
  'config-operation':[...COMMON,'intent_hash','approval_hash','approval_id','preview_id','preview_payload_hash','local_change_receipt_id','local_change_receipt_hash',...TIMES,'payload_hash'],
  'config-execution-grant':[...COMMON,'payload_hash','grant_id','grant_request_id','receipt_id','admission_id','owner_generation','current_revision',...TIMES],
};
const LOCAL=[...COMMON,'preview_id','preview_payload_hash','intent_hash','approval_hash','local_change_receipt_id','confirmed_at','expires_at'];
const ACCEPTANCE=[...COMMON,'accept_id','preview_id','preview_payload_hash','local_change_receipt_id','local_change_receipt_hash','accepted_at','expires_at'];
const ADMISSION=[...COMMON,'admission_id','receipt_id','payload_hash','owner_generation','current_revision','admitted_at','expires_at'];
const OUTCOME_REF=['operation_id','payload_hash','receipt_id','admission_id','admission_hash','grant_id','grant_hash','owner_generation'];
const TERMINAL=[...OUTCOME_REF,'terminal_id','kind','sequence','recorded_at'];
const REPORT=[...OUTCOME_REF,'report_id','phase','state','error_code','sequence','spent_sequence','started_at','apply','restore','revision','witness','terminal_receipt','observed_at'];
const TTL={'config-consent-preview':CONFIG_LIMITS.preview_ttl_ms,'config-operation':CONFIG_LIMITS.effect_max_ms,'config-execution-grant':CONFIG_LIMITS.grant_ttl_ms};
const REPORT_STATES=Object.freeze({apply:Object.freeze(['applying','applied','verified','failed','unknown']),restore:Object.freeze(['restore_pending','restored','restore_conflict','restore_unknown'])});
export { REPORT_STATES as CONFIG_REPORT_STATES };
export const CONFIG_CONTROLS=Object.freeze({
  preview:Object.freeze(['preview_id','operation_id']),accept:Object.freeze(['accept_id','preview_id','operation_id','local_change_receipt_id','preview_payload_hash','local_change_receipt_hash']),
  poll:Object.freeze(['poll_id','case_id']),admit:Object.freeze(['admission_id','operation_id','payload_hash','receipt_id','owner_generation','current_revision']),
  grant:Object.freeze(['grant_request_id','operation_id','payload_hash','receipt_id','admission_id','current_revision']),report:Object.freeze(REPORT),status:Object.freeze(['status_id','operation_id','payload_hash','receipt_id']),
});
export const CONFIG_ADMIN=Object.freeze({
  propose:Object.freeze(['proposal_id','operation_id','case_id','device_id','case_epoch','local_consent_epoch','excerpt_transfer_id','config_profile_id','changes','duration_ms']),
  approve:Object.freeze(['approval_id','operation_id','intent_hash']),revoke:Object.freeze(['revoke_id','operation_id']),read:Object.freeze(['case_id','device_id']),
});
const encoder=new TextEncoder(),fail=()=>{throw new HttpError(400,'SUPPORT_INVALID_CONFIG_CONTRACT');};
function check(ok){if(!ok)fail();}
const match=(v,re)=>typeof v==='string'&&re.test(v),hex=v=>match(v,/^[0-9a-f]{64}$/),owner=v=>match(v,/^[0-9a-f]{32}$/);
const integer=v=>Number.isSafeInteger(v)&&v>=0&&!Object.is(v,-0),positive=v=>integer(v)&&v>0;
const fields=(v,names,versioned=true)=>{try{exactFields(v,versioned?['schema_version',...names]:names);}catch{fail();}};
function input(value,limit=8192) {
  try {
    if(typeof value==='string'||value instanceof Uint8Array){check((typeof value==='string'?encoder.encode(value).length:value.byteLength)<=limit);value=strictJSON(typeof value==='string'?value:new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(value));}
    const json=canonical(value);check(json.length<=limit);return strictJSON(json);
  }catch{fail();}
}
const same=(a,b,keys)=>{for(const k of keys){check(Object.hasOwn(a,k)&&Object.hasOwn(b,k));check(canonical(a[k])===canonical(b[k]));}};
const without=(v,key)=>Object.fromEntries(Object.entries(v).filter(([k])=>k!==key));
export const hashConfigIntent=v=>digest(canonical(v));
export const hashConfigApproval=v=>digest(canonical(without(v,'approval_hash')));
export const hashConfigPayload=v=>digest(canonical(without(v,'payload_hash')));
export const hashConfigPreview=v=>digest(canonical(v));
export const hashConfigLocalChangeReceipt=v=>digest(canonical(v));
export const hashConfigAcceptance=v=>digest(canonical(v));
export const hashConfigAdmission=v=>digest(canonical(v));
export const hashConfigGrant=v=>digest(canonical(v));
export const hashConfigOutcome=v=>digest(canonical(v));
export function configProfile(id){const p=CONFIG_PROFILES.find(r=>r.config_profile_id===id);check(p);return p;}
export function validateConfigChanges(id,changes,{from}={}) {
  const p=configProfile(id);check(Array.isArray(changes)&&changes.length===CONFIG_LIMITS.changes);
  const c=changes[0];fields(c,['key','from','to'],false);const k=p.keys.find(x=>x.key===c.key);check(k&&k.values.includes(c.from)&&k.values.includes(c.to)&&c.from!==c.to);
  if(from!==undefined)check(c.from===from);return changes;
}
function common(v) {
  check(v.product==='hermes-mcs'&&match(v.audience,/^[A-Za-z0-9:_-]{1,100}$/)&&uuid(v.operation_id)&&uuid(v.claim_id)&&uuid(v.key_id));
  for(const key of ['tenant','installation'])check(match(v[key],/^[a-z0-9][a-z0-9_-]{0,63}$/));
  check(uuid(v.device_id)&&uuid(v.case_id)&&match(v.environment,/^[a-z0-9_-]{1,32}$/)&&match(v.realm_epoch,/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/));
  for(const key of ['policy_epoch','device_epoch','case_epoch','local_consent_epoch','base_revision'])check(positive(v[key]));
  validateConfigChanges(v.config_profile_id,v.changes);check(integer(v.effect_expires_at));
}
function window(v,purpose,now,allowExpired) {
  check(integer(now)&&typeof allowExpired==='boolean');for(const key of TIMES)check(integer(v[key]));
  check(v.issued_at<=v.not_before&&v.not_before<v.expires_at&&v.expires_at-v.issued_at<=TTL[purpose]&&v.expires_at<=v.effect_expires_at);
  check(v.effect_expires_at>v.issued_at&&v.effect_expires_at-v.issued_at<=CONFIG_LIMITS.effect_max_ms);
  // Historical validation waives expiry only, never a future not_before or any signature/hash/context check.
  check(now>=v.not_before&&(allowExpired||now<v.expires_at));
}
export function validateConfigIntent(value,{now}={}) {
  const v=input(value);fields(v,INTENT);check(v.schema_version==='sdc.support.config-intent.v1'&&integer(now));common(v);
  check(uuid(v.proposal_id)&&uuid(v.excerpt_transfer_id)&&hex(v.excerpt_sha256)&&v.restore==='from_if_own_generation'&&hex(v.requested_by)&&integer(v.issued_at)&&v.issued_at<=now);
  check(v.effect_expires_at-v.issued_at>=CONFIG_LIMITS.effect_min_ms&&v.effect_expires_at-v.issued_at<=configProfile(v.config_profile_id).max_effect_ms);return v;
}
export async function validateConfigApproval(value,{now,intent,allowExpired=false}={}) {
  const v=input(value),i=validateConfigIntent(intent,{now});fields(v,APPROVAL);check(v.schema_version==='sdc.support.config-approval.v1');
  check(uuid(v.approval_id)&&hex(v.approved_by)&&v.operation_id===i.operation_id&&v.proposal_id===i.proposal_id&&v.effect_expires_at===i.effect_expires_at&&v.issued_at>=i.issued_at);
  window(v,'config-operation',now,allowExpired);check(v.intent_hash===await hashConfigIntent(i));check(hex(v.approval_hash)&&v.approval_hash===await hashConfigApproval(v));return v;
}
export async function validateConfigTypedPayload(purpose,value,{now,allowExpired=false}={}) {
  check(CONFIG_PURPOSES.includes(purpose)&&integer(now)&&typeof allowExpired==='boolean');const v=input(value);fields(v,SIGNED[purpose]);check(v.schema_version===`sdc.support.${purpose}.v1`);common(v);
  for(const key of ['intent_hash','approval_hash','preview_payload_hash','local_change_receipt_hash','payload_hash','requested_by','approved_by'])if(Object.hasOwn(v,key))check(hex(v[key]));
  for(const key of ['proposal_id','preview_id','approval_id','local_change_receipt_id','grant_id','grant_request_id','receipt_id','admission_id'])if(Object.hasOwn(v,key))check(uuid(v[key]));
  if(purpose==='config-operation')check(v.payload_hash===await hashConfigPayload(v));
  if(purpose==='config-execution-grant')check(owner(v.owner_generation)&&v.current_revision===v.base_revision);
  window(v,purpose,now,allowExpired);return v;
}
/** Full retained intent/approval are mandatory; a flat preview's self-consistent hashes alone are not authorization. */
export async function validateConfigConsentPreview(value,{now,intent,approval,allowExpired=false}={}) {
  const v=input(value),i=input(intent),a=input(approval);
  const p=await validateConfigTypedPayload('config-consent-preview',v,{now,allowExpired});const approved=await validateConfigApproval(a,{now,intent:i,allowExpired:true});
  same(p,i,[...COMMON,'proposal_id','requested_by']);check(p.intent_hash===await hashConfigIntent(i)&&p.approval_hash===approved.approval_hash&&p.approved_by===approved.approved_by);
  check(p.issued_at>=approved.issued_at&&p.not_before>=approved.not_before&&p.expires_at<=approved.expires_at);return p;
}
/** Receipt semantics: the exact displayed change and receipt were persisted locally after confirmation. This is a device claim. */
export async function validateConfigLocalChangeReceipt(value,{now,preview,intent,approval,allowExpired=false}={}) {
  const v=input(value),p=input(preview),i=input(intent),a=input(approval);fields(v,LOCAL);check(v.schema_version==='sdc.support.config-local-change-receipt.v1');common(v);
  check(typeof allowExpired==='boolean'&&integer(now)&&uuid(v.preview_id)&&uuid(v.local_change_receipt_id)&&hex(v.preview_payload_hash)&&hex(v.intent_hash)&&hex(v.approval_hash)&&integer(v.confirmed_at)&&integer(v.expires_at));
  const shown=await validateConfigConsentPreview(p,{now,intent:i,approval:a,allowExpired:true});same(v,shown,[...COMMON,'preview_id','intent_hash','approval_hash']);
  check(v.preview_payload_hash===await hashConfigPreview(shown));
  // expires_at is the accept deadline, not the lifetime of an already accepted operation.
  check(v.confirmed_at>=shown.not_before&&v.confirmed_at<shown.expires_at&&v.expires_at===shown.expires_at&&now>=v.confirmed_at&&(allowExpired||now<v.expires_at));return v;
}
/** Exact server ACK of durable receipt acceptance; it is neither a grant nor proof of device persistence. */
export async function validateConfigAcceptance(value,{now,receipt,preview,intent,approval,allowExpired=false}={}) {
  const v=input(value),r=input(receipt),p=input(preview),i=input(intent),a=input(approval);fields(v,ACCEPTANCE);check(v.schema_version==='sdc.support.config-acceptance.v1');common(v);
  check(typeof allowExpired==='boolean'&&integer(now)&&uuid(v.accept_id)&&uuid(v.preview_id)&&uuid(v.local_change_receipt_id)&&hex(v.preview_payload_hash)&&hex(v.local_change_receipt_hash)&&integer(v.accepted_at)&&integer(v.expires_at));
  const saved=await validateConfigLocalChangeReceipt(r,{now,preview:p,intent:i,approval:a,allowExpired:true});
  const approved=await validateConfigApproval(a,{now,intent:i,allowExpired:true});same(v,saved,[...COMMON,'preview_id','preview_payload_hash','local_change_receipt_id']);
  check(v.local_change_receipt_hash===await hashConfigLocalChangeReceipt(saved)&&v.accepted_at>=saved.confirmed_at&&v.accepted_at<saved.expires_at);
  check(v.expires_at===Math.min(saved.effect_expires_at,approved.expires_at)&&v.accepted_at<v.expires_at&&now>=v.accepted_at&&(allowExpired||now<v.expires_at));return v;
}
export async function validateConfigAdmission(value,{now,operation,allowExpired=false}={}) {
  const v=input(value),op=input(operation);fields(v,ADMISSION);check(v.schema_version==='sdc.support.config-admission.v1');common(v);
  check(typeof allowExpired==='boolean'&&integer(now)&&uuid(v.admission_id)&&uuid(v.receipt_id)&&hex(v.payload_hash)&&owner(v.owner_generation)&&positive(v.current_revision)&&integer(v.admitted_at)&&integer(v.expires_at));
  const o=await validateConfigTypedPayload('config-operation',op,{now,allowExpired:true});same(v,o,[...COMMON,'payload_hash']);
  check(v.current_revision===o.base_revision&&v.admitted_at>=o.not_before&&v.admitted_at<o.expires_at&&v.expires_at===o.expires_at&&now>=v.admitted_at&&(allowExpired||now<v.expires_at));return v;
}
/** Related records must be independently retained and signature/authentication-checked by the caller. No API wrapper is installed. */
export async function validateConfigAuthorizationChain(value,{now,allowExpired=false}={}) {
  const c=input(value,16384);fields(c,['intent','approval','preview','receipt','acceptance','operation','admission','grant'],false);check(typeof allowExpired==='boolean'&&integer(now));
  for(const record of Object.values(c))check(record!==null&&typeof record==='object'&&!Array.isArray(record));
  // Clone the entire chain before the first await, so caller mutation cannot replace retained evidence during hashing.
  const i=validateConfigIntent(c.intent,{now}),a=await validateConfigApproval(c.approval,{now,intent:i,allowExpired});
  const p=await validateConfigConsentPreview(c.preview,{now,intent:i,approval:a,allowExpired:true});
  const r=await validateConfigLocalChangeReceipt(c.receipt,{now,preview:p,intent:i,approval:a,allowExpired:true});
  const ack=await validateConfigAcceptance(c.acceptance,{now,receipt:r,preview:p,intent:i,approval:a,allowExpired});
  const o=await validateConfigTypedPayload('config-operation',c.operation,{now,allowExpired});same(o,p,[...COMMON,'intent_hash','approval_hash','preview_id']);
  check(o.approval_id===a.approval_id&&o.preview_payload_hash===await hashConfigPreview(p)&&o.local_change_receipt_id===r.local_change_receipt_id&&o.local_change_receipt_hash===await hashConfigLocalChangeReceipt(r));
  check(o.issued_at>=ack.accepted_at&&o.expires_at<=ack.expires_at&&o.expires_at<=a.expires_at);
  const n=await validateConfigAdmission(c.admission,{now,operation:o,allowExpired});const g=await validateConfigTypedPayload('config-execution-grant',c.grant,{now,allowExpired});
  same(g,o,[...COMMON,'payload_hash']);same(g,n,['admission_id','receipt_id','owner_generation','current_revision']);
  check(g.issued_at>=n.admitted_at&&g.expires_at<=n.expires_at&&g.expires_at<=ack.expires_at);return c;
}
export function validateConfigWitness(value,{profile,now}={}) {
  const v=input(value);fields(v,['config_profile_id','key','observed_value','revision','observed_at','source'],false);
  const p=configProfile(v.config_profile_id),k=p.keys.find(x=>x.key===v.key);check(k&&k.values.includes(v.observed_value)&&positive(v.revision)&&integer(v.observed_at)&&v.source==='running_process');
  if(profile!==undefined)check(v.config_profile_id===profile);if(now!==undefined)check(integer(now)&&v.observed_at<=now+CONFIG_LIMITS.observed_future_ms);return v;
}
/** Durable owner claim: this admission's apply/restore writers ended and will not write again; not an attestation. */
export function validateConfigTerminalReceipt(value) {
  const v=input(value);fields(v,TERMINAL);check(v.schema_version==='sdc.support.config-terminal-writer.v1');outcomeRef(v);
  check(uuid(v.terminal_id)&&['apply_failed_prewrite','restored','restore_conflict'].includes(v.kind)&&positive(v.sequence)&&integer(v.recorded_at));return v;
}
function outcomeRef(v) {
  for(const k of ['operation_id','receipt_id','admission_id','grant_id'])check(uuid(v[k]));for(const k of ['payload_hash','admission_hash','grant_hash'])check(hex(v[k]));check(owner(v.owner_generation));
}
function reportShape(value,now) {
  const v=input(value);fields(v,REPORT);check(v.schema_version==='sdc.support.config-report.v1');outcomeRef(v);
  check(integer(now)&&Object.hasOwn(REPORT_STATES,v.phase)&&REPORT_STATES[v.phase].includes(v.state)&&CONFIG_ERROR_CODES.includes(v.error_code));
  check(positive(v.sequence)&&positive(v.spent_sequence)&&v.spent_sequence<v.sequence&&integer(v.observed_at)&&v.observed_at<=now+CONFIG_LIMITS.observed_future_ms);
  check(v.started_at===null||integer(v.started_at)&&v.started_at<=v.observed_at);check(v.revision===null||positive(v.revision));
  if(v.apply!==null){fields(v.apply,['sequence','applied_at','applied_revision'],false);check(positive(v.apply.sequence)&&v.apply.sequence>v.spent_sequence&&v.apply.sequence<=v.sequence&&integer(v.apply.applied_at)&&positive(v.apply.applied_revision)&&v.started_at!==null&&v.started_at<=v.apply.applied_at&&v.apply.applied_at<=v.observed_at);}
  if(v.restore!==null){fields(v.restore,['sequence','restored_at','restored_revision'],false);check(v.apply!==null&&positive(v.restore.sequence)&&v.restore.sequence>v.apply.sequence&&v.restore.sequence<=v.sequence&&integer(v.restore.restored_at)&&v.restore.restored_at>=v.apply.applied_at&&v.restore.restored_at<=v.observed_at&&positive(v.restore.restored_revision));}
  if(v.witness!==null){v.witness=validateConfigWitness(v.witness,{now});check(v.witness.observed_at<=v.observed_at&&v.witness.revision===v.revision);}
  if(v.terminal_receipt!==null){v.terminal_receipt=validateConfigTerminalReceipt(v.terminal_receipt);same(v.terminal_receipt,v,OUTCOME_REF);check(v.terminal_receipt.sequence===v.sequence&&v.terminal_receipt.recorded_at<=v.observed_at);}
  const rules={applying:['IN_PROGRESS'],applied:['APPLIED'],verified:['VERIFIED'],failed:['BASE_REVISION_CONFLICT','LOCAL_PERMISSION_DENIED','PREWRITE_FAILED'],unknown:['APPLY_OUTCOME_UNKNOWN'],restore_pending:['RESTORE_PENDING'],restored:['RESTORED'],restore_conflict:['RESTORE_CONFLICT'],restore_unknown:['RESTORE_OUTCOME_UNKNOWN','RESTORE_PREWRITE_FAILED']};check(rules[v.state].includes(v.error_code));
  if(['applying','failed','unknown'].includes(v.state))check(v.apply===null&&v.restore===null&&v.revision===null&&v.witness===null);
  if(v.state==='applying')check(v.started_at!==null);
  if(['applied','verified'].includes(v.state))check(v.apply!==null&&v.restore===null&&v.revision===v.apply.applied_revision);
  if(v.phase==='restore')check(v.apply!==null);
  if(['restore_pending','restore_unknown'].includes(v.state))check(v.restore===null&&v.revision===null&&v.witness===null);
  if(v.state==='restored')check(v.restore!==null&&v.revision===v.restore.restored_revision&&v.witness!==null);
  if(v.state==='restore_conflict')check(v.restore===null&&positive(v.revision)&&v.witness===null&&v.revision>v.apply.applied_revision);
  if(v.state==='verified')check(v.witness!==null);
  const terminal={failed:'apply_failed_prewrite',restored:'restored',restore_conflict:'restore_conflict'}[v.state];
  check(terminal?v.terminal_receipt!==null&&v.terminal_receipt.kind===terminal:v.terminal_receipt===null);
  if(v.terminal_receipt!==null){check(v.terminal_receipt.recorded_at>=(v.restore?.restored_at??v.apply?.applied_at??v.started_at??0));if(v.apply!==null)check(v.terminal_receipt.sequence>v.apply.sequence);if(v.restore!==null)check(v.terminal_receipt.sequence>=v.restore.sequence);}return v;
}
/** Caller first binds the outcome/terminal receipt to retained operation/grant/admission via validateConfigOutcome. A boolean is never evidence. */
export function configSlotHeld(state,{terminalReceipt=null}={}) {
  check(CONFIG_STATES.includes(state));if(['expired','canceled'].includes(state))return false;
  const kind={failed:'apply_failed_prewrite',restored:'restored',restore_conflict:'restore_conflict'}[state];
  if(!kind||terminalReceipt===null)return true;return validateConfigTerminalReceipt(terminalReceipt).kind!==kind;
}
/** Historical proof, not execution authority/attestation. Omit previous to record late history; supply it only to guard forward state updates. */
export async function validateConfigOutcome(value,{now,operation,grant,admission,previous=null}={}) {
  const v=input(value),op=input(operation),gr=input(grant),ad=input(admission),prior=previous===null?null:input(previous);
  const r=reportShape(v,now),o=await validateConfigTypedPayload('config-operation',op,{now,allowExpired:true}),g=await validateConfigTypedPayload('config-execution-grant',gr,{now,allowExpired:true}),n=await validateConfigAdmission(ad,{now,operation:o,allowExpired:true});
  same(g,o,[...COMMON,'payload_hash']);same(g,n,['admission_id','receipt_id','owner_generation','current_revision']);check(g.issued_at>=n.admitted_at&&g.expires_at<=n.expires_at);
  same(r,g,['operation_id','payload_hash','receipt_id','admission_id','owner_generation','grant_id']);check(r.grant_hash===await hashConfigGrant(g)&&r.admission_hash===await hashConfigAdmission(n));
  check(r.observed_at>=g.not_before);if(r.terminal_receipt!==null)check(r.terminal_receipt.recorded_at>=g.not_before);
  if(r.started_at!==null)check(r.started_at>=g.not_before&&r.started_at<g.expires_at);
  if(r.apply!==null)check(r.apply.applied_revision>o.base_revision&&r.apply.applied_at>=g.not_before&&r.apply.applied_at<g.expires_at);
  if(r.restore!==null)check(r.restore.restored_revision>r.apply.applied_revision);
  if(r.witness!==null){check(r.witness.config_profile_id===o.config_profile_id&&r.witness.key===o.changes[0].key);check(r.witness.observed_value===(r.state==='restored'?o.changes[0].from:o.changes[0].to));check(r.witness.observed_at>=(r.restore?.restored_at??r.apply.applied_at));}
  if(prior!==null){const p=await validateConfigOutcome(prior,{now,operation:o,grant:g,admission:n});same(r,p,OUTCOME_REF);check(r.spent_sequence===p.spent_sequence&&r.sequence>=p.sequence&&r.observed_at>=p.observed_at);
    if(r.sequence===p.sequence)check(await hashConfigOutcome(r)===await hashConfigOutcome(p));
    if(p.started_at!==null)check(r.started_at===p.started_at);
    if(p.apply!==null)same(r.apply??{},p.apply,['sequence','applied_at','applied_revision']);
    if(p.restore!==null)same(r.restore??{},p.restore,['sequence','restored_at','restored_revision']);
    if(p.terminal_receipt!==null)check(await hashConfigOutcome(r)===await hashConfigOutcome(p));
    if(p.phase==='restore')check(r.phase==='restore');if(p.state==='verified'&&r.phase==='apply')check(r.state==='verified');
    if(p.state==='unknown')check(r.state!=='applying');if(p.state==='restore_unknown')check(r.state!=='restore_pending');
  }
  return r;
}
export function validateConfigControl(kind,value,{now}={}) {
  check(Object.hasOwn(CONFIG_CONTROLS,kind));if(kind==='report')return reportShape(value,now);
  const v=input(value);fields(v,CONFIG_CONTROLS[kind]);check(v.schema_version===`sdc.support.config-${kind}.v1`);
  for(const key of ['preview_id','operation_id','accept_id','local_change_receipt_id','poll_id','case_id','admission_id','receipt_id','grant_request_id','status_id'])if(Object.hasOwn(v,key))check(uuid(v[key]));
  for(const key of ['payload_hash','preview_payload_hash','local_change_receipt_hash'])if(Object.hasOwn(v,key))check(hex(v[key]));
  if(Object.hasOwn(v,'owner_generation'))check(owner(v.owner_generation));if(Object.hasOwn(v,'current_revision'))check(positive(v.current_revision));return v;
}
export function validateConfigAdmin(kind,value) {
  check(Object.hasOwn(CONFIG_ADMIN,kind));const v=input(value);fields(v,CONFIG_ADMIN[kind],false);
  for(const key of ['proposal_id','operation_id','case_id','device_id','excerpt_transfer_id','approval_id','revoke_id'])if(Object.hasOwn(v,key))check(uuid(v[key]));
  if(kind==='approve')check(hex(v.intent_hash));if(kind==='propose'){check(positive(v.case_epoch)&&positive(v.local_consent_epoch)&&validateConfigChanges(v.config_profile_id,v.changes));check(integer(v.duration_ms)&&v.duration_ms>=CONFIG_LIMITS.effect_min_ms&&v.duration_ms<=configProfile(v.config_profile_id).max_effect_ms);}return v;
}
export { SCOPE as CONFIG_SCOPE };
