import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { strictJSON } from '../src/security.js';
import { COMPONENTS, STAGES, CODES, SEVERITIES, PLATFORM_COMPONENTS, PLATFORM_CODES, LIMITS, VERSIONS, CONSENT_SCOPE, validateBatch, validateStatusRequest, validateArtifactSubmit } from '../fleet/diagnostics/contracts.js';
import { DIAGNOSTIC_DEVICE_ROUTES, DIAGNOSTIC_ADMIN_ROUTES } from '../fleet/diagnostics/broker.js';

const schemaURL=new URL('../contracts/diagnostics/diagnostics.schema.json',import.meta.url);
const fixtureURL=new URL('../contracts/diagnostics/diagnostics-vectors.json',import.meta.url);
const apiURL=new URL('../docs/api/diagnostics-openapi.yaml',import.meta.url);
const documents=new Map();
const document=url=>{const key=url.href;if(!documents.has(key))documents.set(key,JSON.parse(readFileSync(url,'utf8')));return documents.get(key);};
const schema=document(schemaURL),fixture=document(fixtureURL),api=document(apiURL);
const object=value=>value!==null&&typeof value==='object'&&!Array.isArray(value);
const equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const resolve=(reference,base)=>{
  const url=new URL(reference,base),pointer=url.hash.slice(1);url.hash='';
  assert.equal(url.protocol,'file:','contract references must remain local');
  let value=document(url);
  for(const part of pointer.split('/').slice(1))value=value?.[decodeURIComponent(part).replaceAll('~1','/').replaceAll('~0','~')];
  assert.notEqual(value,undefined,reference);return {value,url};
};

// Closed-fixture keyword subset shared with the other contract tests, plus array and multipleOf keywords; shape only.
function matches(definition,value,base=schemaURL) {
  if(definition.$ref){const target=resolve(definition.$ref,base);if(!matches(target.value,value,target.url))return false;}
  if('const'in definition&&!equal(value,definition.const))return false;
  if(definition.enum&&!definition.enum.some(entry=>equal(value,entry)))return false;
  if(definition.allOf&&!definition.allOf.every(entry=>matches(entry,value,base)))return false;
  if(definition.oneOf&&definition.oneOf.filter(entry=>matches(entry,value,base)).length!==1)return false;
  if(definition.type) {
    const types=Array.isArray(definition.type)?definition.type:[definition.type];
    if(!types.some(type=>({object:object(value),array:Array.isArray(value),string:typeof value==='string',
      integer:Number.isInteger(value),number:typeof value==='number'&&Number.isFinite(value),boolean:typeof value==='boolean',null:value===null})[type]))return false;
  }
  if(typeof value==='number'&&((definition.minimum!==undefined&&value<definition.minimum)||(definition.maximum!==undefined&&value>definition.maximum)||(definition.multipleOf&&value%definition.multipleOf!==0)))return false;
  if(typeof value==='string'&&definition.pattern&&!new RegExp(definition.pattern).test(value))return false;
  if(Array.isArray(value)) {
    if(definition.minItems!==undefined&&value.length<definition.minItems||definition.maxItems!==undefined&&value.length>definition.maxItems)return false;
    if(definition.uniqueItems&&new Set(value.map(v=>JSON.stringify(v))).size!==value.length)return false;
    if(definition.items&&!value.every(v=>matches(definition.items,v,base)))return false;
    if(definition['x-unique-key']&&new Set(value.map(v=>JSON.stringify(definition['x-unique-key'].map(k=>v?.[k])))).size!==value.length)return false;
  }
  if(object(value)) {
    if(definition.required?.some(key=>!Object.hasOwn(value,key)))return false;
    if(definition.additionalProperties===false&&Object.keys(value).some(key=>!Object.hasOwn(definition.properties??{},key)))return false;
    if(Object.entries(definition.properties??{}).some(([key,entry])=>Object.hasOwn(value,key)&&!matches(entry,value[key],base)))return false;
  }
  return true;
}
const valid=(name,value)=>matches(schema.$defs[name],value);
function scanReferences(value,base,seen=new Set()) {
  if(!value||typeof value!=='object')return;
  if(value.$ref){const key=new URL(value.$ref,base).href;if(!seen.has(key)){seen.add(key);const target=resolve(value.$ref,base);scanReferences(target.value,target.url,seen);}}
  for(const child of Object.values(value))scanReferences(child,base,seen);
}
const runtime={Batch:v=>validateBatch(structuredClone(v),{now:fixture.now}),StatusRequest:v=>validateStatusRequest(structuredClone(v)),
  ArtifactSubmit:v=>validateArtifactSubmit(structuredClone(v),{now:fixture.now})};
const accepts=async(name,value)=>{try{await runtime[name](value);return true;}catch{return false;}};

test('ERR vectors match only their closed definitions and the runtime validators agree',async()=>{
  assert.equal(fixture.positive.length,14);assert.equal(fixture.negative.length,25);
  for(const entry of fixture.positive){assert.equal(valid(entry.definition,entry.value),true,entry.name);if(runtime[entry.definition])assert.equal(await accepts(entry.definition,entry.value),true,entry.name);}
  for(const entry of fixture.negative){assert.equal(valid(entry.definition,entry.value),false,entry.name);if(runtime[entry.definition])assert.equal(await accepts(entry.definition,entry.value),false,entry.name);}
  for(const entry of fixture.raw_negative){
    let parsed=null;try{parsed=strictJSON(entry.text);}catch{}
    assert.ok(parsed===null||entry.text.charCodeAt(0)===0xfeff,entry.name);
  }
});

test('ERR enums, limits and consent scope are one source across schema, runtime and DDL',()=>{
  const e=schema.$defs.Event.properties;
  assert.deepEqual(e.component.enum,COMPONENTS);assert.deepEqual(e.stage.enum,STAGES);assert.deepEqual(e.code.enum,CODES);assert.deepEqual(e.severity.enum,SEVERITIES);
  assert.deepEqual(schema.$defs.PlatformFault.properties.component.enum,PLATFORM_COMPONENTS);assert.deepEqual(schema.$defs.PlatformFault.properties.code.enum,PLATFORM_CODES);
  assert.deepEqual(schema['x-limits'],LIMITS);assert.equal(schema['x-max-raw-bytes'],16384);assert.equal(schema['x-json-max-depth'],8);
  assert.deepEqual(fixture.positive.find(v=>v.name==='Consent scope').value,JSON.parse(JSON.stringify(CONSENT_SCOPE)));
  const ddl=readFileSync(new URL('../fleet/migrations/0015_diagnostic_events.sql',import.meta.url),'utf8');
  for(const [column,values] of [['component',COMPONENTS],['stage',STAGES],['code',CODES],['severity',SEVERITIES]]) {
    const match=ddl.match(new RegExp(`\\n ${column} TEXT NOT NULL CHECK\\(${column} IN \\(([^)]*)\\)\\)`));
    assert.ok(match,column);assert.deepEqual(match[1].split(',').map(v=>v.replaceAll("'",'')),[...values],column);
  }
  assert.match(ddl,/event_count BETWEEN 1 AND 64/);assert.match(ddl,/count BETWEEN 1 AND 100000/);assert.match(ddl,/bucket_start%600000=0/);
  assert.match(ddl,/content_expires_at=accepted_at\+604800000/);assert.match(ddl,/expires_at=accepted_at\+15552000000/);
  assert.equal(LIMITS.retention_ms,604800000);assert.equal(LIMITS.receipt_retention_ms,15552000000);assert.equal(LIMITS.consent_max_ms,7776000000);
  assert.doesNotMatch(ddl.replace(/--[^\n]*/g,''),/support_restart|provision|heartbeat/);
});

test('ERR largest valid batch and artifact submission fit the 16KiB body limit',async()=>{
  const now=fixture.now,events=Array.from({length:LIMITS.events_per_batch},(_,i)=>({component:'notification',stage:'shutdown',code:'INTEGRITY_FAILURE',severity:'critical',bucket_start:now-i*LIMITS.bucket_ms,count:LIMITS.count_max}));
  const batch={schema_version:VERSIONS.batch,batch_id:'00000000-0000-4000-8000-000000000001',consent_epoch:Number.MAX_SAFE_INTEGER,events,dropped_events:LIMITS.dropped_max,partial:true};
  assert.ok(valid('Batch',batch)&&await accepts('Batch',batch));
  assert.ok(new TextEncoder().encode(JSON.stringify(batch,null,1)).byteLength<=LIMITS.max_body_bytes);
  const submit=fixture.positive.find(v=>v.name==='Artifact submit').value;
  const big={...submit,case_epoch:Number.MAX_SAFE_INTEGER,local_consent_epoch:Number.MAX_SAFE_INTEGER,artifact:{...submit.artifact,events,dropped_events:LIMITS.dropped_max,partial:true}};
  assert.ok(new TextEncoder().encode(JSON.stringify(big)).byteLength<=LIMITS.max_body_bytes);
});

test('ERR references resolve offline and every owned object branch is closed',()=>{
  scanReferences(schema,schemaURL);scanReferences(api,apiURL);
  (function closed(value) {
    if(!value||typeof value!=='object')return;
    if(value.type==='object'){assert.equal(value.additionalProperties,false);assert.deepEqual([...value.required].sort(),Object.keys(value.properties).sort());}
    Object.values(value).forEach(closed);
  })(schema);
  const text=JSON.stringify(fixture);
  assert.doesNotMatch(text,/PRIVATE KEY|private_key|pkcs8|password|Bearer /);
});

test('ERR OpenAPI paths equal the runtime route maps and never reuse support, restart or R1 routes',()=>{
  assert.equal(api.openapi,'3.1.0');
  assert.deepEqual(Object.keys(api.paths).sort(),[...Object.keys(DIAGNOSTIC_DEVICE_ROUTES),...Object.keys(DIAGNOSTIC_ADMIN_ROUTES)].sort());
  for(const other of ['restart-openapi.yaml','restart-registration-openapi.yaml'])
    for(const path of Object.keys(JSON.parse(readFileSync(new URL(other,apiURL),'utf8')).paths))assert.equal(Object.hasOwn(api.paths,path),false,path);
  for(const [path,item] of Object.entries(api.paths)) {
    assert.deepEqual(Object.keys(item),['post']);const op=item.post,device=path.startsWith('/v2/diagnostics/');
    assert.ok(path.startsWith('/v2/diagnostics/')||path.startsWith('/admin/v1/diagnostics/'),path);
    assert.deepEqual(op.security,[device?{DeviceHMAC:[]}:{AccessJWT:[]}]);assert.equal(op['x-max-raw-bytes'],16384);
    if(device)assert.deepEqual(op.parameters.map(p=>resolve(p.$ref,apiURL).value.name),['X-SDC-Device','X-SDC-Key-ID','X-SDC-Time','X-SDC-Nonce','X-SDC-Signature']);
    assert.deepEqual(Object.keys(op.responses).sort(),['200','400','401','403','409','413','415','429','503']);
    for(const [status,response] of Object.entries(op.responses)) {
      const r=response.$ref?resolve(response.$ref,apiURL).value:response;
      assert.equal(r.headers['Cache-Control'].schema.const,'no-store');
      const target=resolve(r.content['application/json'].schema.$ref,apiURL).value;
      if(status==='200'&&device)assert.ok(Object.hasOwn(target.properties,'request_id'),path);
      if(status!=='200')assert.ok(Object.hasOwn(target.properties.code,'enum'));
    }
  }
  assert.match(api.info.description,/accepted in status means only stored receipt metadata matched/);
  assert.match(schema['x-status-semantics'],/never grants/);
});

test('ERR closed error schema covers shared JSON Access credential quota and storage refusals',()=>{
  const codes=schema.$defs.ErrorResponse.properties.code.enum;
  for(const code of ['STORAGE_UNAVAILABLE','ACCESS_UNAVAILABLE','CSRF_UNAVAILABLE','UNSUPPORTED_MEDIA','UNSUPPORTED_ENCODING','EMPTY_BODY','INVALID_UTF8','KEY_UNAVAILABLE','GLOBAL_LIMITS_UNAVAILABLE'])assert.ok(codes.includes(code),code);
  assert.equal(codes.includes('SYNTHETIC_FREE_TEXT'),false);
});
