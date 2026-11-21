import { HttpError, exactFields, strictJSON, MAX_BODY } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { canonical } from './contracts.js';

const LIMITS=Object.freeze({diagnostic_report:1048576,config_excerpt:16384});
// state語彙はDB CHECK/TRANSFER_STATESと一致させる。deny系の終端(expired/revoked/rejected相当)は
// stateではなくdeny_reason列で表現されるため、manifestのstate値としては受理しない。
const STATES=Object.freeze(['prepared','receiving','staged','validated','available','reconciling','deleted']);
const TERMINAL=Object.freeze(['deleted']);
const SCOPE=['tenant','installation','device_id','environment','case_id'];
const MANIFEST=['schema_version','artifact_id','data_type','payload_schema','generator_id','recipient_id',...SCOPE,'sha256','size','created_at','expires_at','state','content_type','encoding','compression'];
const TRANSFER=['schema_version','transfer_id','artifact_id',...SCOPE,'direction','sha256','size','created_at','expires_at','attempts','max_attempts','state'];
const REGISTRATION=['data_type','payload_schema','generator_id','recipient_id','max_bytes'];
const encoder=new TextEncoder();
const fail=()=>{throw new HttpError(400,'SUPPORT_INVALID_TRANSFER_CONTRACT');};
const check=ok=>{if(!ok)fail();};
const nonnegative=v=>Number.isSafeInteger(v)&&v>=0&&!Object.is(v,-0);
const positive=v=>nonnegative(v)&&v>0;
const token=v=>typeof v==='string'&&/^[a-z][a-z0-9._-]{0,95}$/.test(v);
const hash=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);

function input(value) {
  try {
    if(typeof value==='string'||value instanceof Uint8Array) {
      check((typeof value==='string'?encoder.encode(value).byteLength:value.byteLength)<=MAX_BODY);
      value=strictJSON(typeof value==='string'?value:new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(value));
    }
    // Metadata contains only fixed ASCII tokens; artifact content is not parsed or canonicalized here.
    canonical(value);return value;
  } catch {fail();}
}
function fields(value,names) {try{exactFields(value,names);}catch{fail();}}
function scope(value) {
  for(const key of ['tenant','installation'])check(typeof value[key]==='string'&&/^[a-z0-9][a-z0-9_-]{0,63}$/.test(value[key]));
  check(uuid(value.device_id)&&uuid(value.case_id)&&typeof value.environment==='string'&&/^[a-z0-9_-]{1,32}$/.test(value.environment));
}
function expectedScope(expected,{direction=false}={}) {
  check(expected&&typeof expected==='object'&&!Array.isArray(expected)&&!(expected instanceof Uint8Array));
  const v=input(expected);fields(v,[...SCOPE,...(direction?['direction']:[])]);scope(v);
  if(direction)check(['device_to_central','central_to_device'].includes(v.direction));return v;
}
function lifetime(value) {
  check(nonnegative(value.created_at)&&nonnegative(value.expires_at)&&value.expires_at>value.created_at&&value.expires_at-value.created_at<=604800000);
}
function clock(value,now,allowExpired) {
  check(nonnegative(now)&&typeof allowExpired==='boolean'&&now>=value.created_at&&(allowExpired||now<value.expires_at));
}
function manifestShape(value) {
  const v=input(value);fields(v,MANIFEST);
  check(v.schema_version==='sdc.support.artifact-manifest.v1'&&uuid(v.artifact_id)&&Object.hasOwn(LIMITS,v.data_type));
  check(token(v.payload_schema)&&token(v.generator_id)&&token(v.recipient_id));scope(v);
  check(hash(v.sha256)&&positive(v.size)&&v.size<=LIMITS[v.data_type]&&STATES.includes(v.state));lifetime(v);
  check(v.content_type==='application/json'&&v.encoding==='utf-8'&&v.compression==='none');return v;
}
function transferShape(value) {
  const v=input(value);fields(v,TRANSFER);
  check(v.schema_version==='sdc.support.transfer.v1'&&uuid(v.transfer_id)&&uuid(v.artifact_id));scope(v);
  check(['device_to_central','central_to_device'].includes(v.direction)&&hash(v.sha256)&&positive(v.size)&&v.size<=1048576);
  check(nonnegative(v.attempts)&&v.attempts<=4&&v.max_attempts===4&&STATES.includes(v.state));lifetime(v);return v;
}

/** registration and expected must come from independent trusted registries/authorization, never the submitted body. */
export function validateArtifactManifest(value,{now,expected,registration,allowExpired=false}={}) {
  const v=manifestShape(value),target=expectedScope(expected);
  check(registration&&typeof registration==='object'&&!Array.isArray(registration)&&!(registration instanceof Uint8Array));
  const registered=input(registration);fields(registered,REGISTRATION);
  check(Object.hasOwn(LIMITS,registered.data_type)&&positive(registered.max_bytes)&&registered.max_bytes<=LIMITS[registered.data_type]);
  for(const key of ['payload_schema','generator_id','recipient_id'])check(token(registered[key]));
  for(const key of REGISTRATION.slice(0,4))check(v[key]===registered[key]);
  for(const key of SCOPE)check(v[key]===target[key]);
  check(v.size<=registered.max_bytes);clock(v,now,allowExpired);return v;
}

/** manifest must first pass trusted registration validation; metadata agreement is not body validation or consent. */
export function validateTransferDescriptor(value,{now,manifest,expected,allowExpired=false}={}) {
  const v=transferShape(value),artifact=manifestShape(manifest),target=expectedScope(expected,{direction:true});
  for(const key of [...SCOPE,'direction'])check(v[key]===target[key]);
  for(const key of ['artifact_id',...SCOPE,'sha256','size'])check(v[key]===artifact[key]);
  check(v.created_at>=artifact.created_at&&v.expires_at<=artifact.expires_at);
  clock(artifact,now,allowExpired);clock(v,now,allowExpired);return v;
}

/** Identity/retry invariants only; the DB must enforce the full state/revision CAS, consent, quota and writer proofs. */
export function assertSameTransfer(previous,next) {
  try {
    const before=transferShape(previous),after=transferShape(next);
    for(const key of TRANSFER)if(!['state','attempts'].includes(key))check(before[key]===after[key]);
    check(after.attempts>=before.attempts);
    check(!TERMINAL.includes(before.state)||TERMINAL.includes(after.state));
    return after;
  } catch {throw new HttpError(409,'SUPPORT_TRANSFER_CONFLICT');}
}
