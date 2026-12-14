import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { canonical } from '../fleet/support/contracts.js';

const schemaURL=new URL('../contracts/provision/provision.schema.json',import.meta.url);
const fixtureURL=new URL('../contracts/provision/provision-vectors.json',import.meta.url);
const apiURL=new URL('../docs/api/provision-openapi.yaml',import.meta.url);
const documents=new Map();
const document=url=>{
  if(!documents.has(url.href))documents.set(url.href,JSON.parse(readFileSync(url,'utf8')));
  return documents.get(url.href);
};
const schema=document(schemaURL),fixture=document(fixtureURL),api=document(apiURL);
const clone=structuredClone;
const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const resolve=(reference,base)=>{
  const url=new URL(reference,base),pointer=url.hash.slice(1);url.hash='';
  assert.equal(url.protocol,'file:','contract references must remain local');
  let value=document(url);
  for(const part of pointer.split('/').slice(1)){const key=decodeURIComponent(part).replaceAll('~1','/').replaceAll('~0','~');value=value&&Object.hasOwn(value,key)?value[key]:undefined;}
  assert.notEqual(value,undefined,reference);return {value,url};
};

// Same local closed-fixture matcher as R4b, with array/contains constraints; no runtime authorization claim.
function matches(definition,value,base=schemaURL) {
  if(definition.$ref){const target=resolve(definition.$ref,base);if(!matches(target.value,value,target.url))return false;}
  if('const'in definition&&!equal(value,definition.const))return false;
  if(definition.enum&&!definition.enum.some(entry=>equal(value,entry)))return false;
  if(definition.allOf&&!definition.allOf.every(entry=>matches(entry,value,base)))return false;
  if(definition.anyOf&&!definition.anyOf.some(entry=>matches(entry,value,base)))return false;
  if(definition.oneOf&&definition.oneOf.filter(entry=>matches(entry,value,base)).length!==1)return false;
  if(definition.type) {
    const types=Array.isArray(definition.type)?definition.type:[definition.type];
    const kinds={object:object(value),array:Array.isArray(value),string:typeof value==='string',integer:Number.isSafeInteger(value),number:typeof value==='number'&&Number.isFinite(value),boolean:typeof value==='boolean',null:value===null};
    if(!types.some(type=>Object.hasOwn(kinds,type)&&kinds[type]))return false;
  }
  if(typeof value==='number'&&((definition.minimum!==undefined&&value<definition.minimum)||(definition.maximum!==undefined&&value>definition.maximum)))return false;
  if(typeof value==='string'&&((definition.minLength!==undefined&&value.length<definition.minLength)||(definition.maxLength!==undefined&&value.length>definition.maxLength)||(definition.pattern&&!new RegExp(definition.pattern).test(value))))return false;
  if(Array.isArray(value)) {
    if(definition.minItems!==undefined&&value.length<definition.minItems||definition.maxItems!==undefined&&value.length>definition.maxItems)return false;
    if(definition.uniqueItems&&new Set(value.map(canonical)).size!==value.length)return false;
    if(definition.items&&value.some(entry=>!matches(definition.items,entry,base)))return false;
    if(definition.contains){const count=value.filter(entry=>matches(definition.contains,entry,base)).length;if(count<(definition.minContains??1)||count>(definition.maxContains??Infinity))return false;}
  }
  if(object(value)) {
    if(definition.required?.some(key=>!Object.hasOwn(value,key)))return false;
    if(definition.additionalProperties===false&&Object.keys(value).some(key=>!Object.hasOwn(definition.properties??{},key)))return false;
    if(Object.entries(definition.properties??{}).some(([key,entry])=>Object.hasOwn(value,key)&&!matches(entry,value[key],base)))return false;
  }
  return true;
}
const valid=(definition,value)=>Object.hasOwn(schema.$defs,definition)&&matches(schema.$defs[definition],value);
const positive=name=>clone(fixture.positive.find(entry=>entry.name===name)?.value);
function scanReferences(value,base,seen=new Set()) {
  if(!value||typeof value!=='object')return;
  if(value.$ref){const key=new URL(value.$ref,base).href;if(!seen.has(key)){seen.add(key);const target=resolve(value.$ref,base);scanReferences(target.value,target.url,seen);}}
  Object.values(value).forEach(child=>scanReferences(child,base,seen));
}
const controls=['Issue','Read','Revoke','Status','Ack'];
const hash=value=>createHash('sha256').update(value).digest('hex');

test('Provision positive/refusal fixtures cover all five closed controls plus policy bundle and HTTP wrappers',()=>{
  assert.ok(fixture.positive.length>=10);assert.ok(fixture.negative.length>=25);
  for(const entry of fixture.positive)assert.equal(valid(entry.definition,entry.value),true,entry.name);
  for(const entry of fixture.negative)assert.equal(valid(entry.definition,entry.value),false,entry.name);
  for(const name of controls){assert.ok(fixture.positive.some(e=>e.definition===name+'Request'));assert.ok(fixture.negative.some(e=>e.definition===name+'Request'));}
});

test('Provision exact requests reject missing fields and caller-selected trust or sensitive material',()=>{
  const fields={Issue:['schema_version','issue_id','root_id','profile_id','enrollment_id','device_id','expected_generation','expected_provision_id'],
    Read:['schema_version','provision_id','root_id'],Revoke:['schema_version','revoke_id','provision_id','root_id','bundle_hash','expected_generation'],
    Status:['schema_version','provision_id','root_id','bundle_hash','local_receipt_id'],Ack:['schema_version','ack_id','provision_id','root_id','bundle_hash','local_receipt_id','applied_at']};
  for(const name of controls){
    const request=positive(name+' handler request');assert.deepEqual(Object.keys(request),fields[name]);
    for(const key of fields[name]){const missing=clone(request);delete missing[key];assert.equal(valid(name+'Request',missing),false,name+':'+key);}
    for(const key of ['patient_body','raw_log','secret','path','url','origin','pin','kid','audience','issuer_ref','tenant','installation','request_id','csrf'])
      assert.equal(valid(name+'Request',{...request,[key]:'SYNTHETIC_REFUSED'}),false,name+':'+key);
  }
});

test('Provision issue pairs initial zero/null and later explicit generation/ID with profile-bound device selection',()=>{
  const issue=positive('Issue handler request');assert.equal(issue.expected_generation,0);assert.equal(issue.expected_provision_id,null);assert.equal(issue.device_id,null);
  assert.equal(valid('IssueRequest',{...issue,expected_generation:1}),false);
  assert.equal(valid('IssueRequest',{...issue,expected_provision_id:issue.issue_id}),false);
  for(const profile_id of ['support','restart'])assert.equal(valid('IssueRequest',{...issue,profile_id}),false);
  assert.equal(valid('IssueRequest',positive('Support issue after registration')),true);
  assert.equal(valid('IssueRequest',positive('Restart issue at generation limit')),true);
});

test('Provision public profiles and bundles never mix old and restart signature purposes or monitor device identities',()=>{
  const policy=positive('Four known public profiles');assert.equal(policy.profiles.length,4);
  for(const profile of ['monitor','support','restart','auto']){
    const bundle=positive(profile+' bundle');assert.equal(valid('Bundle',bundle),true);
    assert.equal(bundle.profile_id,profile);assert.equal(bundle.pins.length,profile==='monitor'?0:1);
    for(const key of ['device_id','claim_id','device_epoch'])assert.equal(bundle[key]===null,profile==='monitor',key);
    assert.equal(valid('Bundle',{...bundle,private_key:'SYNTHETIC_NOT_A_KEY'}),false);
  }
  const support=positive('support bundle').pins[0],restart=positive('restart bundle').pins[0],auto=positive('auto bundle').pins[0];
  assert.deepEqual(support.purposes,['operation','execution-grant','consent-preview']);assert.deepEqual(restart.purposes,['restart-operation','restart-execution-grant','restart-consent-preview']);
  assert.deepEqual(auto.purposes,['mcs-auto-offer-v3','mcs-auto-compatibility-v3','mcs-auto-grant-v3','mcs-auto-ack-v3','mcs-auto-status-v3','mcs-auto-health-ack-v3','mcs-auto-consent-preview-v3','mcs-auto-consent-receipt-v3']);
  assert.equal(valid('SupportPin',restart),false);assert.equal(valid('RestartPin',support),false);assert.equal(valid('AutoPin',{...auto,purposes:support.purposes}),false);
  for(const kind of ['Support','Restart','Auto']){
    const pin=kind==='Support'?support:kind==='Restart'?restart:auto;
    for(const purpose of pin.purposes)assert.equal(valid(kind+'Pins',[{...pin,purposes:pin.purposes.filter(p=>p!==purpose)}]),false,purpose);
    assert.equal(valid(kind+'Pins',Array.from({length:9},(_,i)=>({...pin,kid:'synthetic-'+i}))),false);
  }
  assert.equal(valid('Policy',{...policy,profiles:[policy.profiles[0],{...policy.profiles[0],origin:'https://other.invalid'}]}),false);
});

test('Provision synthetic profiles reuse only the existing public SPKI without private signing material',()=>{
  const oldSupport=document(new URL('../support/signature-vectors.json',schemaURL)),oldRestart=document(new URL('../support/restart-signature-vectors.json',schemaURL));
  const support=positive('support bundle').pins[0],restart=positive('restart bundle').pins[0];
  assert.equal(support.spki,oldSupport.pinned_keys[0].spki);assert.equal(support.kid,oldSupport.pinned_keys[0].kid);
  assert.deepEqual(restart,oldRestart.pinned_keys[0]);
  const publicOnly=value=>{if(!value||typeof value!=='object')return;for(const [key,child]of Object.entries(value)){assert.ok(!['private_key','secret','pkcs8','token'].includes(key),key);publicOnly(child);}};
  publicOnly(positive('Four known public profiles'));for(const profile of ['monitor','support','restart','auto'])publicOnly(positive(profile+' bundle'));
});

test('Provision CJSON bundle/policy hashes include every exact public field and reuse existing canonical bytes',()=>{
  const policy=positive('Four known public profiles');assert.equal(canonical(policy),fixture.canonical.policy);assert.equal(hash(canonical(policy)),fixture.canonical.policy_hash);
  for(const profile of ['monitor','support','restart','auto']){
    const bundle=positive(profile+' bundle'),expected=fixture.canonical.bundles[profile];
    assert.equal(canonical(bundle),expected.canonical);assert.equal(hash(canonical(bundle)),expected.sha256);
    assert.equal(bundle.policy_hash,fixture.canonical.policy_hash);assert.equal(Object.hasOwn(bundle,'bundle_hash'),false);
    assert.notEqual(hash(canonical({...bundle,root_id:'00000000-0000-4000-8000-000000000099'})),expected.sha256);
  }
  const issue=positive('Issue handler result');assert.equal(hash(canonical(issue.bundle)),issue.bundle_hash);
});

test('Provision HTTP-only csrf/request_id wrappers never leak into immutable handler requests or results',()=>{
  for(const name of controls){
    const result=positive(name+' handler result'),wrapped=positive(name+' HTTP response'),{request_id,...data}=wrapped;
    assert.equal(valid('UUID',request_id),true);assert.deepEqual(data,result);assert.equal(valid(name+'Result',wrapped),false);assert.equal(valid(name+'Response',result),false);
    for(const key of Object.keys(wrapped)){const missing=clone(wrapped);delete missing[key];assert.equal(valid(name+'Response',missing),false,name+':'+key);}
    if(['Issue','Read','Revoke'].includes(name)){
      const admin=positive(name+' HTTP admin request'),{csrf,...request}=admin;
      assert.equal(valid('CSRF',csrf),true);assert.deepEqual(request,positive(name+' handler request'));
      assert.equal(valid(name+'Request',admin),false);assert.equal(valid(name+'AdminRequest',request),false);
    }
  }
});

test('Provision read hides revoked superseded expired bundle bytes and status separates current head from issuance',()=>{
  const read=positive('Read handler result');assert.equal(read.status.state,'current');assert.notEqual(read.bundle,null);
  for(const state of ['revoked','superseded','expired']){
    assert.equal(valid('ReadResult',{...read,status:{...read.status,state}}),false);
    const old=positive(state+' read hides bundle');assert.equal(old.bundle,null);assert.equal(valid('ReadResult',old),true);
  }
  const status=positive('Current status with saved ACK');assert.equal(status.receipt.provision_id,status.provision_id);assert.equal(status.receipt.bundle_hash,status.bundle_hash);
  assert.equal(Object.hasOwn(status,'bundle'),false);assert.equal(Object.hasOwn(status,'grant'),false);
});

test('Provision shape leaves RSA current time CAS actor and exact saved hashes to runtime instead of claiming authority',()=>{
  assert.ok(fixture.runtime_only.length>=6);
  for(const entry of fixture.runtime_only){assert.equal(valid(entry.definition,entry.value),true,entry.name);assert.ok(entry.required_runtime_check.length>20);}
  for(const v of [-1,0.5,Number.MAX_SAFE_INTEGER+1])assert.equal(valid('Timestamp',v),false);
  for(const v of [-1,2147483647])assert.equal(valid('ExpectedGeneration',v),false);
  for(const origin of ['http://ingest.invalid','https://user@ingest.invalid','https://ingest.invalid/','https://ingest.invalid:444','https://ingest..invalid','https://ingest.invalid?x=1'])assert.equal(valid('Origin',origin),false,origin);
  assert.equal(valid('Origin','https://ingest.invalid:443'),true);
  assert.match(schema.description,/Shapes do not establish/);assert.match(schema.$defs.SupportPin.description,/Runtime imports RSA3072/);
});

test('Provision references resolve offline and every owned object has closed exact required fields',()=>{
  scanReferences(schema,schemaURL);scanReferences(api,apiURL);
  function closed(value){if(!value||typeof value!=='object')return;if(value.type==='object'){assert.equal(value.additionalProperties,false);assert.deepEqual([...value.required].sort(),Object.keys(value.properties).sort());}Object.values(value).forEach(closed);}
  closed(schema);assert.equal(schema.anyOf.length,5);assert.equal(valid('__proto__',{}),false);assert.equal(valid('constructor',{}),false);
});

test('Provision raw and depth caps and dedicated quotas preserve the existing heartbeat budgets',()=>{
  assert.equal(schema['x-max-raw-bytes'],16384);assert.equal(schema['x-json-max-depth'],8);assert.equal(schema.$defs.Policy['x-max-raw-bytes'],16384);
  assert.deepEqual(schema['x-success-quota'],{issue_per_installation_utc_day:10,read_status_per_root_profile_utc_day:60,ack_revoke_per_root_profile_utc_day:10,shared_global_admission:true,heartbeat_fleet_budget_unchanged:true,same_receipt_replay_increments_dedicated_successes:false});
  const depth=value=>value&&typeof value==='object'?1+Math.max(0,...Object.values(value).map(depth)):0;
  for(const entry of fixture.positive){assert.ok(Buffer.byteLength(JSON.stringify(entry.value))<=16384,entry.name);assert.ok(depth(entry.value)<=8,entry.name);}
  const text=api.info.description;
  for(const phrase of ['raw<=16384','depth<=8','no BOM/duplicate/unknown','no query/redirect/proxy','no-store','fleet.manage','self operator_owner','customer tenant_admin','CSRF and exact Origin','support_operator/auditor cannot distribute','same atomic','heartbeat/fleet budgets unchanged','30-second in-flight','external REALM_EPOCH'])
    assert.ok(text.includes(phrase)||phrase==='same atomic'&&text.includes('Every atomic commit'),phrase);
});

test('Provision freezes existing R1/R4 schemas vectors canonical and authentication wire sources',()=>{
  assert.ok(Object.keys(fixture.source_sha256).length>=20);
  for(const [path,expected]of Object.entries(fixture.source_sha256)){
    assert.doesNotMatch(path,/provision/);assert.match(expected,/^[0-9a-f]{64}$/);assert.equal(hash(readFileSync(new URL(path,schemaURL))),expected,path);
  }
  assert.ok(Object.keys(fixture.source_sha256).some(p=>p.endsWith('hmac-vectors.json')));
  assert.ok(Object.keys(fixture.source_sha256).some(p=>p.endsWith('restart-wire.schema.json')));
});

test('Provision OpenAPI has exactly three admin and two device POST controls with closed referenced wrappers',()=>{
  assert.equal(api.openapi,'3.1.0');assert.equal(api['x-customer-admin-prefix'],'/tenants/{tenant}/{installation}');
  const paths=controls.map(name=>(['Issue','Read','Revoke'].includes(name)?'/admin/v1/provisioning/':'/v2/provisioning/')+name.toLowerCase());
  assert.deepEqual(Object.keys(api.paths).sort(),paths.sort());
  for(const name of controls){
    const admin=['Issue','Read','Revoke'].includes(name),path=(admin?'/admin/v1/provisioning/':'/v2/provisioning/')+name.toLowerCase(),item=api.paths[path],op=item.post;
    assert.deepEqual(Object.keys(item),['post']);assert.equal(op.operationId,'Provision'+name);assert.deepEqual(op.security,[{[admin?'AccessJWT':'DeviceHMAC']:[]}]);
    assert.equal(op.servers[0].url,'https://'+(admin?'console':'ingest')+'.invalid');assert.equal(op['x-max-raw-bytes'],16384);assert.equal(op['x-json-max-depth'],8);assert.equal(op['x-runtime-source'],'fleet/provision.js');
    const request=resolve(op.requestBody.content['application/json'].schema.$ref,apiURL).value;assert.deepEqual(request,schema.$defs[name+(admin?'AdminRequest':'Request')]);assert.equal(op.requestBody.required,true);
    assert.deepEqual(op.parameters.map(p=>resolve(p.$ref,apiURL).value.name),admin?['Origin']:['X-SDC-Device','X-SDC-Key-ID','X-SDC-Time','X-SDC-Nonce']);
    assert.deepEqual(Object.keys(op.responses).sort(),[...(name==='Issue'?['200','201']:['200']),'400','401','403','409','413','415','429','503'].sort());
    if(name==='Issue'){assert.match(op.description,/Initial issuance returns 201/);assert.match(op.description,/replay returns 200/);assert.deepEqual(op.responses['200'],op.responses['201']);}
    for(const [status,ref]of Object.entries(op.responses)){
      const response=resolve(ref.$ref,apiURL).value;assert.equal(response.headers['Cache-Control'].schema.const,'no-store');
      assert.match(response.content['application/json'].schema.$ref,status.startsWith('2')?new RegExp(name+'Response$'):/ErrorResponse$/);
    }
  }
});
