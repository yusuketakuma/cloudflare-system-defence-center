import { HttpError, exactFields, digest } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { canonical } from '../support/contracts.js';

const DAY=86400000;
export const DIAGNOSTIC_EVENT_CONSENT='sdc-diagnostic-events-consent-v1';
export const VERSIONS=Object.freeze({
  batch:'sdc.diagnostics.events.v1',receipt:'sdc.diagnostics.receipt.v1',
  statusRequest:'sdc.diagnostics.status-request.v1',status:'sdc.diagnostics.status.v1',
  artifact:'sdc.diagnostics.case-artifact.v1',artifactSubmit:'sdc.diagnostics.case-artifact-submit.v1',artifactReceipt:'sdc.diagnostics.case-artifact-receipt.v1',
  platformFault:'sdc.diagnostics.platform-fault.v1',
});
// Fixed central numbers; product spool values are obligations on the sender, not server state.
export const LIMITS=Object.freeze({
  max_body_bytes:16384,events_per_batch:64,count_max:100000,dropped_max:1000000,bucket_ms:600000,max_age_ms:7*DAY,max_future_ms:300000,
  device_batches_day:288,tenant_batches_day:20000,device_status_day:1440,status_batch_ids:16,case_artifacts:8,
  // tenant_contracts.diagnostic_days 列は意図的に参照しない(CONSENT_SCOPEの7日固定が契約)。
  retention_ms:7*DAY,receipt_retention_ms:180*DAY,artifact_approval_ms:1800000,consent_min_ms:60000,consent_max_ms:90*DAY,read_rows:500,
  spool_events:1000,spool_bytes:1048576,spool_age_ms:7*DAY,max_retries:3,observer_timeout_ms:2000,
});
export const COMPONENTS=Object.freeze(['runtime','scheduler','notification','connectivity','update','storage','config','connector']);
export const STAGES=Object.freeze(['startup','run','send','receive','apply','verify','shutdown','unknown']);
export const CODES=Object.freeze(['TIMEOUT','UNAVAILABLE','REJECTED','INVALID_STATE','RESOURCE_LIMIT','PERMISSION_DENIED','CONFLICT','INTEGRITY_FAILURE','CRASH','UNKNOWN']);
export const SEVERITIES=Object.freeze(['info','warning','error','critical']);
export const PLATFORM_COMPONENTS=Object.freeze(['ingest','console','support','diagnostics','retention','web','mcs-auto','mcs-auto-publication']);
export const PLATFORM_CODES=Object.freeze(['D1_UNAVAILABLE','ACCESS_UNAVAILABLE','KEY_UNAVAILABLE','SIGNING_UNAVAILABLE','LIMITS_UNAVAILABLE','CONFIG_UNAVAILABLE','UNEXPECTED']);
const EVENT=['component','stage','code','severity','bucket_start','count'];
/** What a grant permits, shown to the approver; status/read never stands in for a grant. */
export const CONSENT_SCOPE=Object.freeze({consent_revision:DIAGNOSTIC_EVENT_CONSENT,target:'device',fields:Object.freeze([...EVENT,'dropped_events','partial']),
  components:COMPONENTS,content_retention_days:7,receipt_retention_days:180,max_validity_days:90,
  excluded:Object.freeze(['patient_data','secrets','paths','urls','exception_text','free_text','raw_logs','files','commands'])});

const fail=()=>{throw new HttpError(400,'INVALID_DIAGNOSTIC');};
const check=ok=>{if(!ok)fail();};
const fields=(v,names)=>{try{exactFields(v,names);}catch{fail();}};
const int=(v,min,max)=>Number.isSafeInteger(v)&&!Object.is(v,-0)&&v>=min&&v<=max;
const hex=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);

// now===null checks the closed shape only, so a stored ID can be matched before its freshness window applies.
function events(list,now) {
  check(Array.isArray(list)&&list.length>=1&&list.length<=LIMITS.events_per_batch);
  const seen=new Set();
  for(const e of list) {
    fields(e,EVENT);
    check(COMPONENTS.includes(e.component)&&STAGES.includes(e.stage)&&CODES.includes(e.code)&&SEVERITIES.includes(e.severity));
    check(int(e.count,1,LIMITS.count_max)&&int(e.bucket_start,0,Number.MAX_SAFE_INTEGER)&&e.bucket_start%LIMITS.bucket_ms===0);
    if(now!==null)check(e.bucket_start>=now-LIMITS.max_age_ms&&e.bucket_start<=now+LIMITS.max_future_ms);
    const key=canonical([e.component,e.stage,e.code,e.severity,e.bucket_start]);check(!seen.has(key));seen.add(key);
  }
  return list;
}
function tail(v) {check(int(v.dropped_events,0,LIMITS.dropped_max)&&typeof v.partial==='boolean');}

export function validateBatch(body,{now}) {
  fields(body,['schema_version','batch_id','consent_epoch','events','dropped_events','partial']);
  check(body.schema_version===VERSIONS.batch&&uuid(body.batch_id)&&int(body.consent_epoch,1,Number.MAX_SAFE_INTEGER));
  events(body.events,now);tail(body);return body;
}
export function validateStatusRequest(body) {
  fields(body,['schema_version','batch_ids']);
  check(body.schema_version===VERSIONS.statusRequest&&Array.isArray(body.batch_ids)&&body.batch_ids.length<=LIMITS.status_batch_ids);
  check(body.batch_ids.every(uuid)&&new Set(body.batch_ids).size===body.batch_ids.length);return body;
}
export function validateArtifact(artifact,{now,caseId}) {
  fields(artifact,['schema_version','case_id','events','dropped_events','partial']);
  check(artifact.schema_version===VERSIONS.artifact&&artifact.case_id===caseId);
  events(artifact.events,now);tail(artifact);return artifact;
}
export async function hashArtifact(artifact) {return digest(canonical(artifact));}
export const artifactSize=artifact=>new TextEncoder().encode(canonical(artifact)).byteLength;
export async function validateArtifactSubmit(body,{now}) {
  fields(body,['schema_version','artifact_id','approval_id','case_id','case_epoch','local_consent_epoch','artifact_sha256','artifact']);
  check(body.schema_version===VERSIONS.artifactSubmit&&uuid(body.artifact_id)&&uuid(body.approval_id)&&uuid(body.case_id)&&hex(body.artifact_sha256));
  check(int(body.case_epoch,1,Number.MAX_SAFE_INTEGER)&&int(body.local_consent_epoch,1,Number.MAX_SAFE_INTEGER));
  validateArtifact(body.artifact,{now,caseId:body.case_id});
  // A correct digest only identifies the bytes; the per-artifact approval row is the consent evidence.
  check(await hashArtifact(body.artifact)===body.artifact_sha256&&artifactSize(body.artifact)<=LIMITS.max_body_bytes);return body;
}

/**
 * ERR-05: never writes the possibly failing D1. Only fixed enums and a 10-minute time reach the injected observer, bounded by a
 * fixed deadline whose AbortSignal is passed along; absent, false, rejected or late is unavailable. A late callback send is never
 * treated as delivered or as safe to repeat.
 */
export async function platformFault(observer,{component,code},now,{timeoutMs=LIMITS.observer_timeout_ms}={}) {
  if(!PLATFORM_COMPONENTS.includes(component)||!PLATFORM_CODES.includes(code)||!Number.isSafeInteger(now))return {state:'invalid'};
  if(typeof observer!=='function')return {state:'unavailable'};
  const record=Object.freeze({schema_version:VERSIONS.platformFault,component,code,bucket_start:now-now%LIMITS.bucket_ms});
  const controller=new AbortController();let timer;
  const deadline=new Promise(resolve=>{timer=setTimeout(()=>{controller.abort();resolve(false);},Math.min(Math.max(timeoutMs,1),LIMITS.observer_timeout_ms));});
  try {
    const delivered=await Promise.race([Promise.resolve().then(()=>observer(record,{signal:controller.signal})).then(v=>v===true,()=>false),deadline]);
    return delivered&&!controller.signal.aborted?{state:'delivered'}:{state:'unavailable'};
  } finally {clearTimeout(timer);}
}
