import { HttpError, exactFields, strictJSON, digest, MAX_BODY } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { publicPackageVersion } from '../inventory.js';

export const SUPPORT_CONSENT='sdc-support-consent-v1';
export const CAPABILITY_REVISION='sdc-support-capabilities-v1';
export const PURPOSE_CODES=Object.freeze(['NOTIFICATION_FAILURE','PROCESS_STALL','CONFIG_MISMATCH','UPDATE_FAILURE','HEALTH_CHECK']);
export const DIAGNOSTIC_IDS=Object.freeze(['runtime.status.v1','notification.health.v1','connectivity.status.v1']);
const encoder=new TextEncoder();
const fail=(code='SUPPORT_INVALID_CONTRACT')=>{throw new HttpError(400,code);};
const check=(ok,code)=>{if(!ok)fail(code);};
const matches=(v,re)=>typeof v==='string'&&re.test(v);
const hex=v=>matches(v,/^[0-9a-f]{64}$/);
const positive=v=>Number.isSafeInteger(v)&&v>0;
const nonnegative=v=>Number.isSafeInteger(v)&&v>=0&&!Object.is(v,-0);
const scopeFields=['tenant','installation','device_id','environment','case_id'];
const epochs=['realm_epoch','policy_epoch','device_epoch','local_consent_epoch','case_epoch'];
const times=['issued_at','not_before','expires_at'];
const omittedIntent=new Set(['payload_hash','approval_id','approval_hash','approved_by']);
const operationFields=['schema_version','operation_id','product','audience',...scopeFields,'type','params','purpose_code','capability_revision','requested_by','approved_by','approval_id','approval_hash','consent_revision',...epochs,...times,'payload_hash'];
const approvalFields=['schema_version','approval_id','intent_hash','approved_by','approval_kind','consent_revision',...epochs,...times,'approval_hash'];
const grantFields=['schema_version','grant_id','grant_request_id','operation_id','payload_hash',...scopeFields,'receipt_id','admission_id','owner_generation','approval_hash',...epochs,...times];
const previewFields=['schema_version','preview_id','product','audience',...scopeFields,'claim_id','key_id','purpose_code','capability_revision','diagnostic_ids','operator_refs','approved_by','consent_revision',...epochs,...times,'consent_expires_at','consent_binding_hash'];
const previewTransient=new Set(['preview_id','issued_at','not_before','expires_at','consent_binding_hash']);

/** Restricted CJSON, shared with Python: ASCII strings, sorted keys, safe integers. */
export function canonical(value) {
  const active=new Set();
  function encode(v,depth) {
    check(depth<=8);
    if(v===null)return 'null';
    if(typeof v==='string'){check(/^[\x20-\x7e]*$/.test(v)&&v.length<=MAX_BODY);return JSON.stringify(v);}
    if(typeof v==='boolean')return String(v);
    if(typeof v==='number'){check(Number.isSafeInteger(v)&&!Object.is(v,-0));return String(v);}
    check(v&&typeof v==='object'&&!active.has(v)&&Object.getOwnPropertySymbols(v).length===0);
    const descriptors=Object.getOwnPropertyDescriptors(v),array=Array.isArray(v);
    check(array||[Object.prototype,null].includes(Object.getPrototypeOf(v)));
    const keys=Object.keys(descriptors);
    check(keys.every(k=>Object.hasOwn(descriptors[k],'value')&&(array&&k==='length'||descriptors[k].enumerable)));
    active.add(v);
    let result;
    if(array) {
      check(v.length<=1024&&keys.length===v.length+1);
      const parts=[];
      for(let i=0;i<v.length;i++){check(Object.hasOwn(descriptors,String(i)));parts.push(encode(descriptors[i].value,depth+1));}
      result='['+parts.join(',')+']';
    } else {
      check(keys.length<=64);
      result='{'+keys.sort().map(k=>{check(/^[\x20-\x7e]+$/.test(k));return JSON.stringify(k)+':'+encode(descriptors[k].value,depth+1);}).join(',')+'}';
    }
    active.delete(v);check(result.length<=MAX_BODY);return result;
  }
  return encode(value,0);
}
function input(value,max=8192) {
  if(typeof value==='string'||value instanceof Uint8Array) {
    check((typeof value==='string'?encoder.encode(value).length:value.byteLength)<=max);
    let text;
    try {text=typeof value==='string'?value:new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(value);}catch{fail();}
    value=strictJSON(text);
  }
  check(canonical(value).length<=max);return value;
}
function fields(value,names) {try{exactFields(value,names);}catch{fail();}}
function commonScope(v) {
  check(matches(v.tenant,/^[a-z0-9][a-z0-9_-]{0,63}$/)&&matches(v.installation,/^[a-z0-9][a-z0-9_-]{0,63}$/));
  check(uuid(v.device_id)&&uuid(v.case_id)&&matches(v.environment,/^[a-z0-9_-]{1,32}$/));
}
function commonEpochs(v) {
  check(matches(v.realm_epoch,/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/));
  for(const key of epochs.slice(1))check(positive(v[key]));
}
function lifetime(v,limit,{now=Date.now(),allowExpired=false,checkTime=true}={}) {
  for(const key of times)check(nonnegative(v[key]));
  check(v.issued_at<=v.not_before&&v.not_before<v.expires_at&&v.expires_at-v.issued_at<=limit);
  if(checkTime)check(nonnegative(now)&&v.not_before<=now&&(allowExpired||now<v.expires_at),'SUPPORT_EXPIRED_OR_NOT_YET_VALID');
}
function operationCore(v,options) {
  check(v.schema_version==='sdc.support.operation.v1'&&uuid(v.operation_id)&&v.product==='hermes-mcs');
  commonScope(v);commonEpochs(v);lifetime(v,1800000,options);
  check(matches(v.audience,/^[A-Za-z0-9:_-]{1,100}$/)&&v.type==='diagnostics.read');
  fields(v.params,['diagnostic_id']);check(DIAGNOSTIC_IDS.includes(v.params.diagnostic_id));
  check(PURPOSE_CODES.includes(v.purpose_code)&&v.capability_revision===CAPABILITY_REVISION&&v.consent_revision===SUPPORT_CONSENT&&hex(v.requested_by));
}
export function validateOperation(value,options={}) {
  const v=input(value);fields(v,operationFields);operationCore(v,options);
  check(uuid(v.approval_id)&&hex(v.approved_by)&&hex(v.approval_hash)&&hex(v.payload_hash));return v;
}
export function validateApproval(value,options={}) {
  const v=input(value);fields(v,approvalFields);
  check(v.schema_version==='sdc.support.approval.v1'&&uuid(v.approval_id)&&hex(v.intent_hash)&&hex(v.approved_by)&&hex(v.approval_hash));
  check(['individual','preauthorized'].includes(v.approval_kind)&&v.consent_revision===SUPPORT_CONSENT);
  commonEpochs(v);lifetime(v,1800000,options);return v;
}
export function validateGrant(value,options={}) {
  const v=input(value);fields(v,grantFields);
  check(v.schema_version==='sdc.support.execution-grant.v1');
  for(const key of ['grant_id','grant_request_id','operation_id','receipt_id','admission_id'])check(uuid(v[key]));
  check(hex(v.payload_hash)&&hex(v.approval_hash)&&matches(v.owner_generation,/^[0-9a-f]{32}$/));
  commonScope(v);commonEpochs(v);lifetime(v,30000,options);return v;
}
function orderedValues(values,max,valid) {
  check(Array.isArray(values)&&values.length>0&&values.length<=max&&values.every((v,i)=>valid(v)&&(i===0||values[i-1]<v)));
}
export function validateConsentPreview(value,options={}) {
  const v=input(value);fields(v,previewFields);
  check(v.schema_version==='sdc.support.consent-preview.v1'&&uuid(v.preview_id)&&v.product==='hermes-mcs');
  commonScope(v);commonEpochs(v);lifetime(v,300000,options);
  check(uuid(v.claim_id)&&uuid(v.key_id)&&positive(v.device_epoch)&&matches(v.audience,/^[A-Za-z0-9:_-]{1,100}$/));
  check(PURPOSE_CODES.includes(v.purpose_code)&&v.capability_revision===CAPABILITY_REVISION&&v.consent_revision===SUPPORT_CONSENT);
  orderedValues(v.diagnostic_ids,3,id=>DIAGNOSTIC_IDS.includes(id));orderedValues(v.operator_refs,16,hex);
  check(hex(v.approved_by)&&hex(v.consent_binding_hash)&&nonnegative(v.consent_expires_at));
  check(v.expires_at<=v.consent_expires_at&&v.consent_expires_at-v.issued_at<=1800000);return v;
}
const without=(v,excluded)=>Object.fromEntries(Object.entries(v).filter(([key])=>!excluded.has(key)));
export async function hashConsentBinding(value) {
  const v=input(value);validateConsentPreview({...v,consent_binding_hash:'0'.repeat(64)},{checkTime:false});
  return digest(canonical(without(v,previewTransient)));
}
export async function hashIntent(value) {
  const v=input(value),names=operationFields.filter(k=>!omittedIntent.has(k));
  check(v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).every(k=>operationFields.includes(k)));
  const core=without(v,omittedIntent);fields(core,names);operationCore(core,{checkTime:false});
  return digest(canonical(core));
}
export async function hashApproval(value) {
  const v=input(value);validateApproval({...v,approval_hash:'0'.repeat(64)},{checkTime:false});
  return digest(canonical(without(v,new Set(['approval_hash']))));
}
export async function hashPayload(value) {
  const v=input(value);validateOperation({...v,payload_hash:'0'.repeat(64)},{checkTime:false});
  return digest(canonical(without(v,new Set(['payload_hash']))));
}
export async function actorRef(identity) {
  check(identity&&matches(identity.issuer,/^[\x21-\x7e]{1,512}$/)&&matches(identity.subject,/^[\x21-\x7e]{1,256}$/));
  return digest(canonical([identity.issuer,identity.subject]));
}

export function validateDiagnosticResult(value) {
  const v=input(value,MAX_BODY);fields(v,['schema_version','diagnostic_id','generated_at','observed_at','status','duration_ms','error_code','data']);
  check(v.schema_version==='sdc.support.diagnostic-result.v1'&&DIAGNOSTIC_IDS.includes(v.diagnostic_id)&&nonnegative(v.generated_at));
  check(v.observed_at===null||nonnegative(v.observed_at)&&v.observed_at<=v.generated_at);
  check(['observed','partial','unknown','failed'].includes(v.status)&&['NONE','SOURCE_UNKNOWN','SOURCE_STALE','SOURCE_UNAVAILABLE','DIAGNOSTIC_FAILED'].includes(v.error_code));
  check((v.status==='observed')===(v.error_code==='NONE'));
  check(v.duration_ms===null||nonnegative(v.duration_ms)&&v.duration_ms<=1800000);
  const data=v.data;
  if(v.diagnostic_id==='runtime.status.v1') {
    fields(data,['mode','process','installed_commit','loaded_commit','installed_version','loaded_version']);
    check(['hermes','standalone','unknown'].includes(data.mode)&&['running','stopped','unknown'].includes(data.process));
    for(const key of ['installed_commit','loaded_commit'])check(data[key]===null||matches(data[key],/^[0-9a-f]{40}$/));
    for(const key of ['installed_version','loaded_version'])check(data[key]===null||publicPackageVersion(data[key]));
  } else if(v.diagnostic_id==='notification.health.v1') {
    fields(data,['service','credential_configured','authentication','retry']);
    check(['running','stopped','unknown'].includes(data.service)&&['configured','unconfigured','unknown'].includes(data.credential_configured));
    check(['valid','reauth_required','unknown'].includes(data.authentication)&&['backoff','unknown'].includes(data.retry));
  } else {
    fields(data,['target_id','connection','duration_ms']);
    check(data.target_id==='sdc-central'&&['reachable','timeout','tls_failed','unknown'].includes(data.connection));
    check(data.duration_ms===null||nonnegative(data.duration_ms)&&data.duration_ms<=1800000);
  }
  return v;
}
export function validateTypedPayload(purpose,value,options={}) {
  if(purpose==='operation')return validateOperation(value,options);
  if(purpose==='execution-grant')return validateGrant(value,options);
  if(purpose==='consent-preview')return validateConsentPreview(value,options);
  fail('SUPPORT_SIGNATURE_PURPOSE_DENIED');
}
