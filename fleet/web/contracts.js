import { HttpError, exactFields, strictJSON, MAX_BODY } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { canonical } from '../support/contracts.js';

const SCOPE=['tenant','installation','asset_id','environment','app_id','boundary_id'];
const EVENT=['schema_version','event_id',...SCOPE,'source_kind','kind','code','route_class','coverage','observed_at','count'];
const EXPECTED=[...SCOPE,'source_kind','max_coverage'];
const PAIRS=Object.freeze({application:{'app.auth_required':'AUTH_REQUIRED','app.membership_denied':'CLINICAL_ACCESS_REQUIRED','app.permission_denied':'INSUFFICIENT_PERMISSION'},access_edge:{'access.auth_allowed':'ACCESS_ALLOWED','access.auth_denied':'ACCESS_DENIED','access.auth_unknown':'ACCESS_UNKNOWN'}});
const COVERAGE=['unknown','sampled','complete'];
const ROUTES=['browser','api','webhook','mobile','health','medical_callback','unknown'];
const encoder=new TextEncoder();
const fail=(status=400,code='WEB_INVALID_EVENT')=>{throw new HttpError(status,code);};
const check=value=>{if(!value)fail();};
const integer=value=>Number.isSafeInteger(value)&&value>=0&&!Object.is(value,-0);
const token=value=>typeof value==='string'&&/^[a-z][a-z0-9._-]{0,95}$/.test(value);

function input(value) {
  try {
    if(typeof value==='string'||value instanceof Uint8Array) {
      check((typeof value==='string'?encoder.encode(value).byteLength:value.byteLength)<=MAX_BODY);
      value=strictJSON(typeof value==='string'?value:new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(value));
    }
    canonical(value);return value;
  } catch {fail();}
}
function fields(value,names) {try{exactFields(value,names);}catch{fail();}}
function scope(value) {
  for(const key of ['tenant','installation'])check(typeof value[key]==='string'&&/^[a-z0-9][a-z0-9_-]{0,63}$/.test(value[key]));
  check(uuid(value.asset_id)&&typeof value.environment==='string'&&/^[a-z0-9_-]{1,32}$/.test(value.environment)&&token(value.app_id)&&token(value.boundary_id));
}

/** expected is independently registered producer scope/capability, never inferred from the submitted event. */
export function validateWebObservation(value,{now,expected}={}) {
  const v=input(value);fields(v,EVENT);scope(v);
  check(v.schema_version==='sdc.web.observation.v1'&&uuid(v.event_id)&&Object.hasOwn(PAIRS,v.source_kind));
  check(typeof v.kind==='string'&&Object.hasOwn(PAIRS[v.source_kind],v.kind)&&PAIRS[v.source_kind][v.kind]===v.code);
  check(ROUTES.includes(v.route_class)&&COVERAGE.includes(v.coverage)&&integer(v.observed_at)&&v.count===1&&integer(now));
  check(expected&&typeof expected==='object'&&!Array.isArray(expected)&&!(expected instanceof Uint8Array));
  const bound=input(expected);fields(bound,EXPECTED);scope(bound);
  check(Object.hasOwn(PAIRS,bound.source_kind)&&COVERAGE.includes(bound.max_coverage));
  if([...SCOPE,'source_kind'].some(key=>v[key]!==bound[key])||COVERAGE.indexOf(v.coverage)>COVERAGE.indexOf(bound.max_coverage))fail(403,'WEB_SCOPE_DENIED');
  if(v.observed_at>now||now-v.observed_at>604800000)fail(400,'WEB_EVENT_TIME_INVALID');
  return v;
}

/** Closed read-query shape only; authentication, asset authorization and primary pagination belong to the caller. */
export function validateWebQuery(value) {
  const v=input(value);fields(v,['schema_version','query_id','limit','before']);
  check(v.schema_version==='sdc.web.v1'&&uuid(v.query_id)&&integer(v.limit)&&v.limit>=1&&v.limit<=100);
  if(v.before!==null){fields(v.before,['received_at','event_id']);check(integer(v.before.received_at)&&uuid(v.before.event_id));}
  return v;
}
