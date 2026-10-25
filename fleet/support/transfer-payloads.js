import { HttpError, strictJSON, exactFields } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { COMPONENTS, STAGES, CODES, SEVERITIES } from '../diagnostics/contracts.js';

const DAY=86400000,MIB=1048576;
/**
 * Static R4c-1 payload registry. generator/recipient values are synthetic candidates (registered:false) until the owning
 * product registers them; a caller must refuse prepare for an unregistered row. No row accepts arbitrary bytes.
 */
export const TRANSFER_PAYLOADS=Object.freeze([
  Object.freeze({data_type:'diagnostic_report',payload_schema:'sdc.support.diagnostic-report.v1',direction:'device_to_central',max_bytes:MIB,generator_id:'mcs.diagnostic-report',recipient_id:'csdc.support-case',registered:false}),
  Object.freeze({data_type:'config_excerpt',payload_schema:'sdc.support.config-excerpt.v1',direction:'device_to_central',max_bytes:16384,generator_id:'mcs.support-profile',recipient_id:'csdc.support-case',registered:false}),
  Object.freeze({data_type:'diagnostic_report',payload_schema:'sdc.support.review-summary.v1',direction:'central_to_device',max_bytes:16384,generator_id:'csdc.support-review',recipient_id:'mcs.support-viewer',registered:false}),
]);
export const PAYLOAD_LIMITS=Object.freeze({report_events:4096,event_count_max:1000000,duration_max_ms:DAY,dropped_max:1000000,observed_past_ms:30*DAY,observed_future_ms:300000,
  findings:64,recommendations:32,poll_intervals:Object.freeze([30,60])});
export const FINDING_CODES=CODES;
export const RECOMMENDATION_CODES=Object.freeze(['NO_ACTION','CHECK_NETWORK','REENTER_CREDENTIALS_LOCALLY','RESTART_VIA_APPROVED_FLOW','UPDATE_TO_RELEASED_VERSION','CONTACT_SUPPORT']);

const fail=()=>{throw new HttpError(400,'SUPPORT_INVALID_TRANSFER_PAYLOAD');};
const check=ok=>{if(!ok)fail();};
const fields=(v,names)=>{try{exactFields(v,names);}catch{fail();}};
const int=(v,min,max)=>Number.isSafeInteger(v)&&!Object.is(v,-0)&&v>=min&&v<=max;
const nullable=(v,min,max)=>v===null||int(v,min,max);
const decoder=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});

/** Projection to the frozen artifact-manifest REGISTRATION fields used by validateArtifactManifest. */
export const manifestRegistration=row=>({data_type:row.data_type,payload_schema:row.payload_schema,generator_id:row.generator_id,recipient_id:row.recipient_id,max_bytes:row.max_bytes});
export function transferPayloadRegistration(dataType,payloadSchema) {
  const row=TRANSFER_PAYLOADS.find(r=>r.data_type===dataType&&r.payload_schema===payloadSchema);check(row);return row;
}
function observed(v,now) {check(v===null||int(v,0,Number.MAX_SAFE_INTEGER)&&v>=now-PAYLOAD_LIMITS.observed_past_ms&&v<=now+PAYLOAD_LIMITS.observed_future_ms);}

const SHAPES={
  'sdc.support.diagnostic-report.v1'(v,now) {
    fields(v,['schema_version','case_id','generated_at','events','dropped_events','partial']);
    observed(v.generated_at,now);check(Array.isArray(v.events)&&v.events.length<=PAYLOAD_LIMITS.report_events);
    for(const e of v.events) {
      fields(e,['component','stage','code','severity','observed_at','count','duration_ms']);
      check(COMPONENTS.includes(e.component)&&STAGES.includes(e.stage)&&CODES.includes(e.code)&&SEVERITIES.includes(e.severity));
      observed(e.observed_at,now);check(int(e.count,1,PAYLOAD_LIMITS.event_count_max)&&nullable(e.duration_ms,0,PAYLOAD_LIMITS.duration_max_ms));
    }
    check(int(v.dropped_events,0,PAYLOAD_LIMITS.dropped_max)&&typeof v.partial==='boolean');
  },
  // Not a writable configuration: a null base_revision means unknown and can never serve as the base of a later change.
  'sdc.support.config-excerpt.v1'(v) {
    fields(v,['schema_version','case_id','profile_id','base_revision','settings']);
    check(v.profile_id==='support-poll'&&nullable(v.base_revision,1,Number.MAX_SAFE_INTEGER));
    fields(v.settings,['poll_interval_seconds']);check(v.settings.poll_interval_seconds===null||PAYLOAD_LIMITS.poll_intervals.includes(v.settings.poll_interval_seconds));
  },
  // Rendered to the customer only; codes are never commands and nothing in it is executed or applied.
  'sdc.support.review-summary.v1'(v) {
    fields(v,['schema_version','case_id','findings','recommendations']);
    check(Array.isArray(v.findings)&&v.findings.length<=PAYLOAD_LIMITS.findings&&Array.isArray(v.recommendations)&&v.recommendations.length<=PAYLOAD_LIMITS.recommendations);
    for(const f of v.findings){fields(f,['component','code','severity']);check(COMPONENTS.includes(f.component)&&FINDING_CODES.includes(f.code)&&SEVERITIES.includes(f.severity));}
    check(v.recommendations.every(r=>RECOMMENDATION_CODES.includes(r))&&new Set(v.recommendations).size===v.recommendations.length);
  },
};

/** raw bytes are validated as stored; the caller hashes the same raw bytes and never a re-serialization. */
export function validateTransferPayload(raw,{dataType,payloadSchema,caseId,now}) {
  const row=transferPayloadRegistration(dataType,payloadSchema);
  check(raw instanceof Uint8Array&&raw.byteLength>=2&&raw.byteLength<=row.max_bytes&&uuid(caseId)&&Number.isSafeInteger(now));
  check(!(raw[0]===0xef&&raw[1]===0xbb&&raw[2]===0xbf));
  let text,value;
  try {text=decoder.decode(raw);value=strictJSON(text);}catch{fail();}
  // Only plain integer literals: an exponent or fraction is a different byte form of a typed number.
  check(!/[0-9][.eE]/.test(text.replace(/"(?:[^"\\]|\\.)*"/g,'""')));
  check(value&&typeof value==='object'&&!Array.isArray(value)&&value.schema_version===payloadSchema&&value.case_id===caseId);
  SHAPES[payloadSchema](value,now);
  return {value,size:raw.byteLength,registration:row};
}
