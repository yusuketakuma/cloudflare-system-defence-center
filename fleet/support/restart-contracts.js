import { HttpError, exactFields, strictJSON, MAX_BODY } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { canonical } from './contracts.js';

const SCOPE=['tenant','installation','device_id','environment','case_id'];
const PLAN=['schema_version','product',...SCOPE,'type','params'];
const PREFLIGHT=['schema_version','product',...SCOPE,'service_id','runtime_generation','started_at','observed_at','owner_alive','update_in_progress','command_intake_in_progress','restarting'];
const GENERATION=/^[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}$/;
const encoder=new TextEncoder();
const reject=(status=400,code='SUPPORT_INVALID_RESTART_CONTRACT')=>{throw new HttpError(status,code);};
const check=ok=>{if(!ok)reject();};
const integer=v=>Number.isSafeInteger(v)&&v>=0&&!Object.is(v,-0);
const matches=(v,re)=>typeof v==='string'&&re.test(v);

function input(value) {
  try {
    if(typeof value==='string'||value instanceof Uint8Array) {
      check((typeof value==='string'?encoder.encode(value).length:value.byteLength)<=MAX_BODY);
      value=strictJSON(typeof value==='string'?value:new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(value));
    }
    canonical(value);return value;
  } catch {reject();}
}
function fields(value,names) {try{exactFields(value,names);}catch{reject();}}
function scope(value) {
  check(matches(value.tenant,/^[a-z0-9][a-z0-9_-]{0,63}$/)&&matches(value.installation,/^[a-z0-9][a-z0-9_-]{0,63}$/));
  check(uuid(value.device_id)&&uuid(value.case_id)&&matches(value.environment,/^[a-z0-9_-]{1,32}$/));
}
function target(expected) {
  check(expected&&typeof expected==='object'&&!Array.isArray(expected)&&!(expected instanceof Uint8Array));
  const v=input(expected);fields(v,SCOPE);scope(v);return v;
}
function sameTarget(value,expected) {
  if(SCOPE.some(key=>value[key]!==expected[key]))reject(409,'SUPPORT_RESTART_TARGET_CONFLICT');
}

/** Stable target metadata only; this neither registers a service nor authorizes/signs a restart. */
export function validateRestartPlan(value,{expected}={}) {
  const v=input(value),bound=target(expected);fields(v,PLAN);scope(v);
  check(v.schema_version==='sdc.support.restart-plan.v1'&&v.product==='hermes-mcs'&&v.type==='service.restart');
  fields(v.params,['service_id','expected_runtime_generation','effects_profile']);
  check(v.params.service_id==='mcs.standalone'&&v.params.effects_profile==='mcs.standalone.restart.v1'&&matches(v.params.expected_runtime_generation,GENERATION));
  sameTarget(v,bound);return v;
}

/** Re-read the trusted owner witness before grant and drain; request metadata is not an owner witness. */
export function validateRestartPreflight(value,{now,expected,plan}={}) {
  const approved=validateRestartPlan(plan,{expected}),v=input(value);fields(v,PREFLIGHT);scope(v);
  check(v.schema_version==='sdc.support.restart-preflight.v1'&&v.product==='hermes-mcs'&&v.service_id==='mcs.standalone');
  check(matches(v.runtime_generation,GENERATION)&&integer(v.started_at)&&integer(v.observed_at)&&integer(now));
  for(const key of ['owner_alive','update_in_progress','command_intake_in_progress','restarting'])check(typeof v[key]==='boolean');
  sameTarget(v,approved);
  if(v.runtime_generation!==approved.params.expected_runtime_generation)reject(409,'SUPPORT_RESTART_TARGET_CONFLICT');
  if(v.started_at>v.observed_at||v.observed_at>now||now-v.observed_at>15000)reject(409,'SUPPORT_RESTART_STALE');
  if(!v.owner_alive||v.update_in_progress||v.command_intake_in_progress||v.restarting)reject(409,'SUPPORT_RESTART_NOT_READY');
  return v;
}
