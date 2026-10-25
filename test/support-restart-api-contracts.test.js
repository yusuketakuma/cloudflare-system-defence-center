import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

const schemaURL=new URL('../contracts/support/restart-api.schema.json',import.meta.url);
const fixtureURL=new URL('../contracts/support/restart-api-vectors.json',import.meta.url);
const apiURL=new URL('../docs/api/restart-openapi.yaml',import.meta.url);
const documents=new Map();
const document=url=>{
  const key=url.href;
  if(!documents.has(key))documents.set(key,JSON.parse(readFileSync(url,'utf8')));
  return documents.get(key);
};
const schema=document(schemaURL),fixture=document(fixtureURL),api=document(apiURL);
const wireURL=new URL('restart-wire.schema.json',schemaURL),wire=document(wireURL);
const wireVectors=document(new URL('restart-wire-vectors.json',schemaURL));
const signatures=document(new URL('restart-signature-vectors.json',schemaURL));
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

// Only the schema keywords used by these closed fixtures are evaluated here.
// This is a shape regression check, not runtime authorization or a general JSON Schema implementation.
function matches(definition,value,base=schemaURL) {
  if(definition.$ref){const target=resolve(definition.$ref,base);if(!matches(target.value,value,target.url))return false;}
  if('const'in definition&&!equal(value,definition.const))return false;
  if(definition.enum&&!definition.enum.some(entry=>equal(value,entry)))return false;
  if(definition.allOf&&!definition.allOf.every(entry=>matches(entry,value,base)))return false;
  if(definition.anyOf&&!definition.anyOf.some(entry=>matches(entry,value,base)))return false;
  if(definition.oneOf&&definition.oneOf.filter(entry=>matches(entry,value,base)).length!==1)return false;
  if(definition.if&&matches(definition.if,value,base)&&definition.then&&!matches(definition.then,value,base))return false;
  if(definition.if&&!matches(definition.if,value,base)&&definition.else&&!matches(definition.else,value,base))return false;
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
  if(Array.isArray(value)) {
    if((definition.minItems!==undefined&&value.length<definition.minItems)||(definition.maxItems!==undefined&&value.length>definition.maxItems))return false;
    if(definition.items&&!value.every(entry=>matches(definition.items,entry,base)))return false;
    if(definition.uniqueItems&&new Set(value.map(entry=>JSON.stringify(entry))).size!==value.length)return false;
  }
  return true;
}
const valid=(name,value)=>matches(schema.$defs[name],value);
const positive=name=>clone(fixture.positive.find(entry=>entry.name===name)?.value);
const names=['Inspection','Preview','Accept','Poll','Admit','Grant','Report','Status'];
const kinds=['inspection','preview','accept','poll','admit','grant','report','status'];
const adminNames=['Register','Revoke','Propose','Approve','Read'];
function scanReferences(value,base,seen=new Set()) {
  if(!value||typeof value!=='object')return;
  if(value.$ref) {
    const key=new URL(value.$ref,base).href;
    if(!seen.has(key)){seen.add(key);const target=resolve(value.$ref,base);scanReferences(target.value,target.url,seen);}
  }
  for(const child of Object.values(value))scanReferences(child,base,seen);
}

test('R4b API synthetic positive vectors match their route-specific closed definitions',()=>{
  assert.equal(fixture.positive.length,66);
  for(const entry of fixture.positive)assert.equal(valid(entry.definition,entry.value),true,entry.name);
});

test('R4b API negative vectors reject legacy cross-purpose partial or overbroad bodies',()=>{
  assert.equal(fixture.negative.length,45);
  for(const entry of fixture.negative)assert.equal(valid(entry.definition,entry.value),false,entry.name);
});

test('R4b API requests reference exactly the unchanged eight restart wire controls',()=>{
  for(const [index,name]of names.entries()) {
    assert.equal(schema.$defs[name+'Request'].$ref,'restart-wire.schema.json#/$defs/control_'+kinds[index]);
    const request=positive(name+' request');assert.deepEqual(request,wireVectors.controls[kinds[index]]);
    for(const key of Object.keys(request)){const missing=clone(request);delete missing[key];assert.equal(valid(name+'Request',missing),false,name+'.'+key);}
    for(const key of ['patient_id','raw_log','secret','tenant','url','path','shell'])assert.equal(valid(name+'Request',{...request,[key]:'synthetic-refused'}),false,name+'.'+key);
  }
  assert.equal(schema['x-max-raw-bytes'],16384);assert.equal(schema['x-json-max-depth'],8);assert.equal(schema['x-signed-payload-max-bytes'],8192);
});

test('R4b handler results and HTTP responses differ only by the standard request ID',()=>{
  for(const name of names) {
    const result=positive(name+' handler result'),response=positive(name+' HTTP response');
    assert.equal(Object.hasOwn(result,'request_id'),false);assert.equal(valid(name+'Response',result),false);
    const {request_id,...unwrapped}=response;assert.ok(valid('UUID',request_id));assert.deepEqual(unwrapped,result);
    assert.equal(valid(name+'Result',response),false);
    for(const key of Object.keys(response)){const missing=clone(response);delete missing[key];assert.equal(valid(name+'Response',missing),false,name+'.'+key);}
  }
  assert.equal(schema.$defs.AcceptResult.$ref,'restart-wire.schema.json#/$defs/acceptance');
  assert.deepEqual(positive('Accept handler result'),wireVectors.acceptance);
});

test('R4b administration strips only csrf and refuses scope service schema and wrapper injection',()=>{
  for(const name of adminNames) {
    const handler=positive('Admin '+name+' handler request'),http=positive('Admin '+name+' HTTP request');
    const {csrf,...stripped}=http;assert.match(csrf,/^[0-9]{10}\.[0-9a-f]{64}$/);assert.deepEqual(stripped,handler);
    assert.deepEqual(schema.$defs['Admin'+name+'Request']['x-handler-fields'],Object.keys(handler));
    assert.equal(valid('Admin'+name+'HandlerRequest',http),false);assert.equal(valid('Admin'+name+'Request',handler),false);
    for(const key of ['tenant','installation','environment','service_id','effects_profile','schema_version','reason'])assert.equal(valid('Admin'+name+'Request',{...http,[key]:'synthetic-refused'}),false);
    const result=positive('Admin '+name+' handler result'),response=positive('Admin '+name+' HTTP response');
    assert.deepEqual(response,{...result,request_id:response.request_id});assert.equal(valid('Admin'+name+'Response',{status:200,data:result,request_id:response.request_id}),false);
  }
});

test('R4b poll permits all four records or all null and rejects every partial combination',()=>{
  const full=positive('Poll HTTP response'),fields=['operation','approval','acceptance','registration'];
  for(let mask=0;mask<16;mask++) {
    const value=clone(full);fields.forEach((key,index)=>{if(!(mask&(1<<index)))value[key]=null;});
    assert.equal(valid('PollResponse',value),mask===0||mask===15,'null mask '+mask);
  }
});

test('R4b API envelope branches reject every old purpose and every different new purpose',()=>{
  const roles={OperationEnvelope:'restart-operation',GrantEnvelope:'restart-execution-grant',PreviewEnvelope:'restart-consent-preview'};
  for(const [name,purpose]of Object.entries(roles))for(const vector of signatures.vectors)assert.equal(valid(name,vector.envelope),vector.purpose===purpose);
  const envelope=signatures.vectors[0].envelope;
  for(const purpose of ['operation','execution-grant','consent-preview','release','unknown'])assert.equal(valid('SignedEnvelope',{...envelope,purpose}),false);
  for(const mutation of [{alg:'RS256'},{kid:'bad\nkid'},{signature:envelope.signature.slice(1)},{payload:envelope.payload+'='},{url:'https://synthetic.invalid'}])assert.equal(valid('SignedEnvelope',{...envelope,...mutation}),false);
});

test('R4b receipt status exposes only accepted-report hash/state/revision and current operation metadata',()=>{
  const value=positive('Status HTTP response');
  assert.deepEqual(Object.keys(value.report).sort(),['body_hash','state','state_revision']);assert.deepEqual(Object.keys(value.operation).sort(),['state','state_revision']);
  assert.deepEqual(schema.$defs.OperationState.enum,['proposed','approved','queued','locally_admitted','grant_consumed','running','succeeded','failed','unknown','canceled','expired','denied']);
  assert.equal(valid('StatusResponse',{...value,report:null,operation:{state:'unknown',state_revision:4}}),true);
  for(const key of ['result','grant','signature','cases','approval','payload'])assert.equal(valid('StatusResponse',{...value,[key]:{}}),false,key);
  for(const key of ['result','receipt_id','operation_id'])assert.equal(valid('StatusResponse',{...value,report:{...value.report,[key]:'synthetic-refused'}}),false,key);
  assert.match(schema.$defs.StatusResult.description,/report=null proves neither no start nor nonacceptance/);
  assert.match(schema.$defs.StatusResult.description,/pregrant admission ACK/);
});

test('R4b succeeded report cannot use null partial causal fields or nonready outcome shape',()=>{
  const report=positive('Report request');assert.equal(valid('ReportRequest',{...report,result:null}),false);
  for(const key of ['start_receipt_id','started_at','drain_completed_at','old_owner_exit_at','handoff_receipt_id','handoff_parent_receipt_id','successor_runtime_generation','ready_observed_at','supervisor_launch_id','successor_launch_id']) {
    const value=clone(report);value.result[key]=null;assert.equal(valid('ReportRequest',value),false,key);
  }
  for(const [key,value]of [['readiness','unknown'],['readiness','not_ready'],['error_code','RESULT_UNKNOWN'],['error_code','READINESS_FAILED']]) {
    const changed=clone(report);changed.result[key]=value;assert.equal(valid('ReportRequest',changed),false,key);
  }
  assert.equal(valid('ReportRequest',{...report,state:'unknown',result:null}),true);
  assert.deepEqual(schema.$defs.ReportState.enum,['running','succeeded','failed','unknown']);
  assert.equal(valid('ReportResponse',{...positive('Report HTTP response'),state_revision:0}),false);
});

test('R4b grant response never substitutes null and documents guarded identical replay',()=>{
  const value=positive('Grant HTTP response');assert.equal(valid('GrantResponse',{...value,grant:null}),false);
  assert.equal(valid('GrantResponse',{...value,state:'expired'}),false);
  assert.match(schema.$defs.GrantResult.description,/Expired\/revoked replay is 409/);
  assert.match(schema.$defs.GrantResult.description,/metadata-only status/);
});

test('R4b admin metadata and registry results are exact branches and list is capped at twenty',()=>{
  const read=positive('Admin Read HTTP response'),metadata=read.operations[0];
  assert.deepEqual(Object.keys(metadata).sort(),['operation_id','case_id','state','intent_hash','payload_hash','expires_at','state_revision'].sort());
  assert.equal(valid('AdminReadResponse',{...read,operations:Array(20).fill(metadata)}),true);
  assert.equal(valid('AdminReadResponse',{...read,operations:Array(21).fill(metadata)}),false);
  assert.equal(valid('Metadata',{...metadata,payload_hash:wireVectors.operation.payload_hash}),true);
  assert.equal(valid('Metadata',{...metadata,intent:wireVectors.intent}),false);
  const revoked=positive('Admin Revoke HTTP response');revoked.registration.state='active';
  assert.equal(valid('AdminRevokeResponse',revoked),false);
  const register=positive('Admin Register HTTP response');register.registration.state='revoked';
  assert.equal(valid('AdminRegisterResponse',register),true);
  assert.deepEqual(register,positive('Admin Register HTTP response after revocation'));
});

test('R4b API schemas and OpenAPI references resolve offline and all owned object branches are closed',()=>{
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
  assert.equal(schema.anyOf.length,13);
});

test('R4b API fixture freezes existing diagnostic and restart wire contract source bytes unchanged',()=>{
  assert.equal(Object.keys(fixture.source_sha256).length,11);
  for(const [path,expected]of Object.entries(fixture.source_sha256)) {
    assert.equal(path.includes('/'),false);assert.match(expected,/^[0-9a-f]{64}$/);
    assert.equal(createHash('sha256').update(readFileSync(new URL(path,schemaURL))).digest('hex'),expected,path);
  }
});

test('R4b API fixtures reuse only the existing public signed records and exact acceptance hash linkage',()=>{
  const poll=positive('Poll HTTP response'),preview=positive('Preview HTTP response'),grant=positive('Grant HTTP response');
  const byPurpose=Object.fromEntries(signatures.vectors.map(entry=>[entry.purpose,entry]));
  for(const [envelope,purpose,key]of [[poll.operation,'restart-operation','operation'],[preview.preview,'restart-consent-preview','preview'],[grant.grant,'restart-execution-grant','grant']]) {
    assert.deepEqual(envelope,byPurpose[purpose].envelope);
    assert.deepEqual(JSON.parse(Buffer.from(envelope.payload,'base64url').toString('ascii')),wireVectors[key]);
  }
  assert.deepEqual(poll.approval,wireVectors.approval);assert.deepEqual(poll.acceptance,wireVectors.acceptance);assert.deepEqual(poll.registration,wireVectors.registration);
  for(const key of ['preview_payload_hash','local_change_receipt_hash'])assert.equal(poll.acceptance[key],wireVectors.operation[key]);
  assert.equal(poll.acceptance.accepted_at,wireVectors.acceptance.accepted_at);assert.equal(poll.acceptance.expires_at,wireVectors.acceptance.expires_at);
  assert.doesNotMatch(JSON.stringify(fixture),/PRIVATE KEY|private_key|pkcs8/);
});

test('R4b OpenAPI lists exactly eight device and ten scoped Console POST routes with fixed security',()=>{
  // JSON serialization is valid YAML 1.2 and needs no additional YAML dependency.
  assert.equal(api.openapi,'3.1.0');assert.equal(Object.keys(api.paths).length,18);
  const device=Object.entries(api.paths).filter(([path])=>path.startsWith('/v2/support/restarts/'));
  const admin=Object.entries(api.paths).filter(([path])=>!path.startsWith('/v2/'));
  assert.equal(device.length,8);assert.equal(admin.length,10);
  const operationIDs=new Set();
  for(const [path,item]of Object.entries(api.paths)) {
    assert.deepEqual(Object.keys(item),['post']);const op=item.post;
    assert.equal(operationIDs.has(op.operationId),false);operationIDs.add(op.operationId);
    assert.equal(op['x-max-raw-bytes'],16384);assert.equal(op['x-runtime-source'],'fleet/support/restarts.js');
    assert.equal(op.requestBody.required,true);
    assert.match(op.requestBody.content['application/json'].schema.$ref,/restart-api\.schema\.json#\/\$defs\/\w+Request$/);
    for(const [status,reference]of Object.entries(op.responses)) {
      const response=resolve(reference.$ref,apiURL).value;
      assert.equal(response.headers['Cache-Control'].schema.const,'no-store');
      assert.match(response.content['application/json'].schema.$ref,status.startsWith('2')?/Response$/:/ErrorResponse$/);
    }
    if(path.startsWith('/v2/')) {
      assert.deepEqual(op.security,[{DeviceHMAC:[]}]);assert.equal(op.parameters.length,4);
      assert.equal(op.servers[0].url,'https://support.invalid');
    } else {
      assert.deepEqual(op.security,[{AccessJWT:[]}]);assert.ok(op.parameters.some(p=>p.$ref.endsWith('/Origin')));
      assert.equal(op.servers[0].url,'https://console.invalid');
      if(path.startsWith('/tenants/'))for(const key of ['tenant','installation'])assert.ok(op.parameters.some(p=>p.$ref.endsWith('/'+key)));
    }
  }
  for(const [,item]of device)assert.equal(Object.hasOwn(item.post.responses,'200'),true);
});

test('R4b API preserves documented current authority separate consent and causal recovery boundaries',()=>{
  const text=api.info.description;
  for(const expected of ['not deployment','Old R4a','raw<=16384','depth<=8','csrf','tenant_admin','operator_owner','five-minute','thirty minutes','thirty seconds','accepted_at+900000ms','READINESS_FAILED','result=null','report=null','pregrant admission','current device/key/claim/fullscope','restart-operation','restart-execution-grant','restart-consent-preview'])assert.ok(text.includes(expected),expected);
  assert.match(text,/diagnostic pins and consent do not authorize restart/);
  assert.match(api.components.securitySchemes.DeviceHMAC.description,/SDC-HMAC-v1 LF audience LF POST LF exact_path/);
  assert.match(api.paths['/v2/support/restarts/operations/grant'].post.description,/expired\/revoked replay is 409, never grant:null/);
  assert.match(api.paths['/admin/v1/support/restarts/services/register'].post.description,/existing maximum\+1/);
  assert.match(api.paths['/v2/support/restarts/operations/status'].post.description,/No result content, signature, grant or list/);
});
