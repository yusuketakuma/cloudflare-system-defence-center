import { HttpError, exactFields, strictJSON, digest } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { canonical } from './contracts.js';
import { TRANSFER_PAYLOADS } from './transfer-payloads.js';

// R4c-1 typed wire. R4a/R4b purposes, shapes and vectors are unchanged; nothing here signs or accepts arbitrary bytes.
export const TRANSFER_PURPOSES=Object.freeze(['transfer-request','transfer-delivery']);
export const TRANSFER_LIMITS=Object.freeze({max_attempts:4,case_items:10,case_bytes:10485760,request_ttl_ms:300000,transfer_ttl_ms:1800000,
  access_ms:7*86400000,orphan_gc_start_ms:86400000,status_ids:1,saved_future_ms:300000});
export const TRANSFER_STATES=Object.freeze(['prepared','receiving','staged','validated','available','reconciling','deleted']);
export const TRANSFER_DENIALS=Object.freeze(['none','revoked','expired','rejected']);
export const TRANSFER_EXPECTED_FIELDS=Object.freeze(['audience','tenant','installation','device_id','environment','case_id','claim_id','key_id','realm_epoch','policy_epoch','device_epoch','case_epoch','local_consent_epoch']);
const SCOPE=['tenant','installation','device_id','environment','case_id'];
const BINDING=['transfer_id','artifact_id','product',...TRANSFER_EXPECTED_FIELDS,'direction','data_type','payload_schema','generator_id','recipient_id'];
const TIMES=['issued_at','not_before','expires_at'];
const SIGNED={
  'transfer-request':[...BINDING,'max_bytes','requested_by','approved_by','approval_id',...TIMES,'request_hash'],
  'transfer-delivery':[...BINDING,'sha256','size','requested_by','approved_by','approval_id',...TIMES,'request_hash'],
};
const DIRECTION={'transfer-request':'device_to_central','transfer-delivery':'central_to_device'};
export const TRANSFER_CONTROLS=Object.freeze({
  poll:Object.freeze(['poll_id','case_id','local_consent_epoch']),
  prepare:Object.freeze(['transfer_id','request_hash','local_receipt_id','sha256','size']),
  status:Object.freeze(['transfer_id']),
  fetch:Object.freeze(['transfer_id','request_hash','local_receipt_id']),
  receipt:Object.freeze(['transfer_id','request_hash','local_receipt_id','sha256','saved_at']),
});
export const TRANSFER_ADMIN=Object.freeze({
  propose:Object.freeze(['transfer_id','artifact_id','case_id','device_id','case_epoch','local_consent_epoch','direction','data_type','payload_schema','content']),
  approve:Object.freeze(['approval_id','transfer_id','intent_hash']),
  revoke:Object.freeze(['revoke_id','transfer_id']),
  read:Object.freeze(['case_id','device_id']),
  artifact:Object.freeze(['transfer_id']),
});
const encoder=new TextEncoder();
const fail=(status=400,code='SUPPORT_INVALID_TRANSFER_CONTRACT')=>{throw new HttpError(status,code);};
const check=ok=>{if(!ok)fail();};
const match=(v,re)=>typeof v==='string'&&re.test(v);
const hex=v=>match(v,/^[0-9a-f]{64}$/);
const integer=v=>Number.isSafeInteger(v)&&v>=0&&!Object.is(v,-0);
const positive=v=>integer(v)&&v>0;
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
function scope(v) {
  for(const key of ['tenant','installation'])check(match(v[key],/^[a-z0-9][a-z0-9_-]{0,63}$/));
  check(uuid(v.device_id)&&uuid(v.case_id)&&match(v.environment,/^[a-z0-9_-]{1,32}$/));
}
function registered(v,direction) {
  const row=TRANSFER_PAYLOADS.find(r=>r.data_type===v.data_type&&r.payload_schema===v.payload_schema);
  check(row&&row.direction===direction&&v.direction===direction&&v.generator_id===row.generator_id&&v.recipient_id===row.recipient_id);return row;
}
const withoutHash=v=>Object.fromEntries(Object.entries(v).filter(([k])=>k!=='request_hash'));
export const hashTransferRequest=async v=>digest(canonical(withoutHash(v)));

/** Closed typed payload for the two R4c purposes; expected bindings are checked separately by the signature verifier. */
export async function validateTransferTypedPayload(purpose,value,{now,allowExpired=false}={}) {
  check(TRANSFER_PURPOSES.includes(purpose)&&Number.isSafeInteger(now)&&typeof allowExpired==='boolean');
  const v=input(value);fields(v,SIGNED[purpose]);
  check(v.schema_version===`sdc.support.${purpose}.v1`&&uuid(v.transfer_id)&&uuid(v.artifact_id)&&uuid(v.approval_id)&&v.product==='hermes-mcs');
  scope(v);check(match(v.audience,/^[A-Za-z0-9:_-]{1,100}$/)&&uuid(v.claim_id)&&uuid(v.key_id)&&match(v.realm_epoch,/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/));
  for(const key of ['policy_epoch','device_epoch','case_epoch','local_consent_epoch'])check(positive(v[key]));
  const row=registered(v,DIRECTION[purpose]);check(hex(v.requested_by)&&hex(v.approved_by));
  if(purpose==='transfer-request')check(positive(v.max_bytes)&&v.max_bytes<=row.max_bytes);
  else check(hex(v.sha256)&&positive(v.size)&&v.size<=row.max_bytes);
  for(const key of TIMES)check(integer(v[key]));
  check(v.issued_at<=v.not_before&&v.not_before<v.expires_at&&v.expires_at-v.issued_at<=TRANSFER_LIMITS.request_ttl_ms&&v.issued_at<=now+1000);
  check(allowExpired||now>=v.not_before&&now<v.expires_at);
  check(hex(v.request_hash)&&v.request_hash===await hashTransferRequest(v));return v;
}

/** Device control bodies (<=16KiB, strict JSON). Content bytes are never a control body. */
export function validateTransferControl(kind,value) {
  check(Object.hasOwn(TRANSFER_CONTROLS,kind));const v=input(value);fields(v,TRANSFER_CONTROLS[kind]);
  check(v.schema_version===`sdc.support.transfer-${kind}.v1`);
  for(const key of ['poll_id','case_id','transfer_id','local_receipt_id'])if(Object.hasOwn(v,key))check(uuid(v[key]));
  for(const key of ['request_hash','sha256'])if(Object.hasOwn(v,key))check(hex(v[key]));
  if(kind==='poll')check(positive(v.local_consent_epoch));
  if(kind==='prepare')check(positive(v.size)&&v.size<=1048576);
  if(kind==='receipt')check(integer(v.saved_at));
  return v;
}

/** Admin bodies. content is the exact central artifact JSON text for central_to_device and null otherwise. */
export function validateTransferAdmin(kind,value) {
  check(Object.hasOwn(TRANSFER_ADMIN,kind));const v=value&&typeof value==='object'&&!Array.isArray(value)?value:fail();
  try{exactFields(v,TRANSFER_ADMIN[kind]);}catch{fail();}
  for(const key of ['transfer_id','artifact_id','case_id','device_id','approval_id','revoke_id'])if(Object.hasOwn(v,key))check(uuid(v[key]));
  if(kind==='approve')check(hex(v.intent_hash));
  if(kind==='propose') {
    check(positive(v.case_epoch)&&positive(v.local_consent_epoch)&&['device_to_central','central_to_device'].includes(v.direction));
    const row=TRANSFER_PAYLOADS.find(r=>r.data_type===v.data_type&&r.payload_schema===v.payload_schema);check(row&&row.direction===v.direction);
    check(v.direction==='device_to_central'?v.content===null:typeof v.content==='string'&&encoder.encode(v.content).byteLength<=row.max_bytes);
  }
  return v;
}

/**
 * Header-first content authentication input. The declared SHA-256 is the HMAC body-hash field, so the signature can be
 * checked and the attempt reserved before any body byte is read; the caller must then recompute and compare the hash.
 */
export const TRANSFER_CONTENT_PREFIX='/v2/support/transfers/content/';
/** transfer_id comes only from the HMAC-signed path. */
export function contentTransferId(path) {
  check(typeof path==='string'&&path.startsWith(TRANSFER_CONTENT_PREFIX));const id=path.slice(TRANSFER_CONTENT_PREFIX.length);check(uuid(id));return id;
}
export function declaredContent(request) {
  const declared=request.headers.get('x-sdc-content-sha256'),length=request.headers.get('content-length');
  check(hex(declared)&&match(length??'',/^(0|[1-9][0-9]{0,6})$/)&&!request.headers.has('content-encoding')&&!request.headers.has('range'));
  check((request.headers.get('content-type')??'')==='application/json');
  const size=Number(length);check(size>=2&&size<=1048576);return {sha256:declared,size};
}

// fetch answers with the exact artifact bytes (application/json, X-SDC-Content-SHA256), never a JSON wrapper or URL.
export const transferResponseFields=Object.freeze({
  poll:['schema_version','request'],prepare:['schema_version','transfer_id','state','attempts_used','max_attempts','expires_at'],
  content:['schema_version','transfer_id','state','sha256','size','available_at'],
  status:['schema_version','transfer_id','state','deny_reason','attempts_used','max_attempts','sha256','size','expires_at'],
  receipt:['schema_version','transfer_id','local_receipt_id','sha256','saved_at','accepted_at'],
});
export { SCOPE as TRANSFER_SCOPE };
