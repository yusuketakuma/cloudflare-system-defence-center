import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

const schemaURL=new URL('../contracts/support/restart-registration.schema.json',import.meta.url);
const fixtureURL=new URL('../contracts/support/restart-registration-vectors.json',import.meta.url);
const apiURL=new URL('../docs/api/restart-registration-openapi.yaml',import.meta.url);
const documents=new Map();
const document=url=>{
  const key=url.href;
  if(!documents.has(key))documents.set(key,JSON.parse(readFileSync(url,'utf8')));
  return documents.get(key);
};
const schema=document(schemaURL),fixture=document(fixtureURL),api=document(apiURL);
const wireVectors=document(new URL('restart-wire-vectors.json',schemaURL));
const restartAPI=document(new URL('restart-openapi.yaml',apiURL));
const clone=structuredClone;
const object=value=>value!==null&&typeof value==='object'&&!Array.isArray(value);
const equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const resolve=(reference,base)=>{
  const url=new URL(reference,base),pointer=url.hash.slice(1);url.hash='';
  assert.equal(url.protocol,'file:','contract references must remain local');
  let value=document(url);
  for(const part of pointer.split('/').slice(1))value=value?.[decodeURIComponent(part).replaceAll('~1','/').replaceAll('~0','~')];
  assert.notEqual(value,undefined,reference);return {value,url};
};

// Same closed-fixture keyword subset as the R4b API contract test; shape regression only, not runtime authorization.
function matches(definition,value,base=schemaURL) {
  if(definition.$ref){const target=resolve(definition.$ref,base);if(!matches(target.value,value,target.url))return false;}
  if('const'in definition&&!equal(value,definition.const))return false;
  if(definition.enum&&!definition.enum.some(entry=>equal(value,entry)))return false;
  if(definition.allOf&&!definition.allOf.every(entry=>matches(entry,value,base)))return false;
  if(definition.anyOf&&!definition.anyOf.some(entry=>matches(entry,value,base)))return false;
  if(definition.oneOf&&definition.oneOf.filter(entry=>matches(entry,value,base)).length!==1)return false;
  if(definition.type) {
    const types=Array.isArray(definition.type)?definition.type:[definition.type];
    if(!types.some(type=>({object:object(value),array:Array.isArray(value),string:typeof value==='string',
      integer:Number.isInteger(value),number:typeof value==='number'&&Number.isFinite(value),boolean:typeof value==='boolean',null:value===null})[type]))return false;
  }
  if(typeof value==='number'&&((definition.minimum!==undefined&&value<definition.minimum)||(definition.maximum!==undefined&&value>definition.maximum)))return false;
  if(typeof value==='string'&&((definition.minLength!==undefined&&value.length<definition.minLength)||(definition.maxLength!==undefined&&value.length>definition.maxLength)||(definition.pattern&&!new RegExp(definition.pattern).test(value))))return false;
  if(object(value)) {
    if(definition.required?.some(key=>!Object.hasOwn(value,key)))return false;
    if(definition.additionalProperties===false&&Object.keys(value).some(key=>!Object.hasOwn(definition.properties??{},key)))return false;
    if(Object.entries(definition.properties??{}).some(([key,entry])=>Object.hasOwn(value,key)&&!matches(entry,value[key],base)))return false;
  }
  return true;
}
const valid=(name,value)=>matches(schema.$defs[name],value);
const positive=name=>clone(fixture.positive.find(entry=>entry.name===name)?.value);
function scanReferences(value,base,seen=new Set()) {
  if(!value||typeof value!=='object')return;
  if(value.$ref) {
    const key=new URL(value.$ref,base).href;
    if(!seen.has(key)){seen.add(key);const target=resolve(value.$ref,base);scanReferences(target.value,target.url,seen);}
  }
  for(const child of Object.values(value))scanReferences(child,base,seen);
}

test('R4b registration read positive and negative vectors match only their closed definitions',()=>{
  assert.equal(fixture.positive.length,5);
  for(const entry of fixture.positive)assert.equal(valid(entry.definition,entry.value),true,entry.name);
  assert.equal(fixture.negative.length,17);
  for(const entry of fixture.negative)assert.equal(valid(entry.definition,entry.value),false,entry.name);
});

test('R4b registration read request is exactly case and saved local receipt and refuses every target selector',()=>{
  const request=positive('Read request');
  assert.deepEqual(Object.keys(request),['schema_version','case_id','local_receipt_id']);
  assert.equal(request.case_id,wireVectors.controls.poll.case_id);
  for(const key of Object.keys(request)){const missing=clone(request);delete missing[key];assert.equal(valid('ReadRequest',missing),false,key);}
  for(const key of ['device_id','tenant','installation','realm_epoch','service_id','service_revision','registration_id','path','query','url','inspection_id','patient_id','secret'])
    assert.equal(valid('ReadRequest',{...request,[key]:'synthetic-refused'}),false,key);
  assert.equal(schema['x-max-raw-bytes'],16384);assert.equal(schema['x-json-max-depth'],8);
  assert.deepEqual(schema['x-success-quota'],{resource_prefix:'restart-registration:',per_device_utc_day:60,store:'admission_usage'});
});

test('R4b registration read returns the unchanged wire registration only when active',()=>{
  const result=positive('Read handler result'),response=positive('Read HTTP response');
  assert.deepEqual(result.registration,wireVectors.registration);
  assert.equal(schema.$defs.ActiveRegistration.allOf[0].$ref,'restart-wire.schema.json#/$defs/registration');
  for(const state of ['revoked','pending',null])assert.equal(valid('ReadResult',{...result,registration:{...result.registration,state}}),false,String(state));
  const {request_id,...unwrapped}=response;assert.ok(valid('UUID',request_id));assert.deepEqual(unwrapped,result);
  assert.equal(valid('ReadResponse',result),false);assert.equal(valid('ReadResult',response),false);
  for(const key of Object.keys(response)){const missing=clone(response);delete missing[key];assert.equal(valid('ReadResponse',missing),false,key);}
  for(const key of ['operation_id','inspection_id','grant','receipt_id','pin','origin','signature'])assert.equal(valid('ReadResponse',{...response,[key]:'synthetic-refused'}),false,key);
});

test('R4b registration read errors reuse the existing fixed code and request ID shape',()=>{
  assert.equal(schema.$defs.ErrorResponse.$ref,'restart-api.schema.json#/$defs/ErrorResponse');
  assert.equal(positive('Scope denied error').code,'SCOPE_DENIED');assert.equal(positive('State conflict error').code,'STATE_CONFLICT');
});

test('R4b registration read references resolve offline and all owned object branches are closed',()=>{
  scanReferences(schema,schemaURL);scanReferences(api,apiURL);
  function closed(value) {
    if(!value||typeof value!=='object')return;
    if(value.type==='object') {
      assert.equal(value.additionalProperties,false);
      assert.deepEqual([...value.required].sort(),Object.keys(value.properties).sort());
    }
    Object.values(value).forEach(closed);
  }
  closed(schema);
  assert.equal(schema.anyOf.length,1);
});

test('R4b registration read fixture freezes every pre-existing support contract and the R4b OpenAPI bytes',()=>{
  assert.equal(Object.keys(fixture.source_sha256).length,17);
  for(const [path,expected]of Object.entries(fixture.source_sha256)) {
    assert.doesNotMatch(path,/restart-registration/);assert.match(expected,/^[0-9a-f]{64}$/);
    assert.equal(createHash('sha256').update(readFileSync(new URL(path,schemaURL))).digest('hex'),expected,path);
  }
  assert.doesNotMatch(JSON.stringify(fixture),/PRIVATE KEY|private_key|pkcs8/);
});

test('R4b registration OpenAPI is one device POST that reuses the unchanged HMAC headers and no-store responses',()=>{
  // JSON serialization is valid YAML 1.2 and needs no additional YAML dependency.
  assert.equal(api.openapi,'3.1.0');assert.deepEqual(Object.keys(api.paths),['/v2/support/restarts/services/read']);
  const item=api.paths['/v2/support/restarts/services/read'];assert.deepEqual(Object.keys(item),['post']);const op=item.post;
  assert.equal(Object.values(restartAPI.paths).some(entry=>entry.post.operationId===op.operationId),false);
  assert.equal(Object.hasOwn(restartAPI.paths,'/v2/support/restarts/services/read'),false);
  assert.deepEqual(op.security,[{DeviceHMAC:[]}]);assert.equal(op.servers[0].url,'https://support.invalid');
  assert.deepEqual(op.parameters.map(p=>resolve(p.$ref,apiURL).value),['XSDCDevice','XSDCKeyID','XSDCTime','XSDCNonce'].map(name=>restartAPI.components.parameters[name]));
  assert.deepEqual(resolve(api.components.securitySchemes.DeviceHMAC.$ref,apiURL).value,restartAPI.components.securitySchemes.DeviceHMAC);
  assert.equal(op['x-max-raw-bytes'],16384);assert.equal(op['x-runtime-source'],'fleet/support/restarts.js');assert.equal(op['x-max-retries'],3);
  assert.equal(op.requestBody.required,true);
  assert.match(op.requestBody.content['application/json'].schema.$ref,/restart-registration\.schema\.json#\/\$defs\/ReadRequest$/);
  assert.deepEqual(Object.keys(op.responses).sort(),['200','400','401','403','409','413','415','429','503']);
  for(const [status,reference]of Object.entries(op.responses)) {
    const response=resolve(reference.$ref,apiURL).value;
    assert.equal(response.headers['Cache-Control'].schema.const,'no-store');
    assert.match(response.content['application/json'].schema.$ref,status==='200'?/ReadResponse$/:/ErrorResponse$/);
  }
});

test('R4b registration OpenAPI documents current authority recheck quota and no self-adopted trust',()=>{
  const text=api.info.description;
  for(const expected of ['not deployment','origin/pin provisioning','depth<=8','raw<=16384','no query, redirect or proxy','not a new signing capability','needs no restart signing key',
    'never self-adopts a received origin or pin','saved local case receipt ID+epoch','one atomic commit','before the first inspection','at most 60',"resource='restart-registration:'+device_id",
    'heartbeat and fleet counters are unchanged','identical body resent is a new read','no business receipt, operation, grant, inspection or pin','never by periodic poll','at most 3 times','never auto-migrates'])
    assert.ok(text.includes(expected),expected);
  const description=api.paths['/v2/support/restarts/services/read'].post.description;
  assert.match(description,/403 SCOPE_DENIED/);assert.match(description,/quota limit is 409 STATE_CONFLICT/);assert.match(description,/outage 503/);
});
