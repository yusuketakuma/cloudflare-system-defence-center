import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { SUPPORT_CONSENT, CAPABILITY_REVISION, PURPOSE_CODES, DIAGNOSTIC_IDS, canonical, actorRef,
  hashIntent, hashApproval, hashPayload, validateOperation, validateApproval, validateGrant, validateDiagnosticResult, validateTypedPayload } from '../fleet/support/contracts.js';

const fixture=JSON.parse(readFileSync(new URL('../contracts/support/signature-vectors.json',import.meta.url),'utf8'));
const operation=()=>structuredClone(fixture.vectors[0].payload),grant=()=>structuredClone(fixture.vectors[1].payload);
const opts={now:fixture.now},clone=structuredClone;
const invalid=fn=>assert.throws(fn,error=>error.status===400);
const result=(diagnostic_id,data)=>({schema_version:'sdc.support.diagnostic-result.v1',diagnostic_id,generated_at:fixture.now,observed_at:null,status:'unknown',duration_ms:null,error_code:'SOURCE_UNKNOWN',data});
const runtime=()=>result('runtime.status.v1',{mode:'unknown',process:'unknown',installed_commit:null,loaded_commit:null,installed_version:null,loaded_version:null});
const notification=()=>result('notification.health.v1',{service:'unknown',credential_configured:'unknown',authentication:'unknown',retry:'unknown'});
const connectivity=()=>result('connectivity.status.v1',{target_id:'sdc-central',connection:'unknown',duration_ms:null});

test('R4a constants permit only the three diagnostics and five fixed purposes',()=>{
  assert.equal(SUPPORT_CONSENT,'sdc-support-consent-v1');assert.equal(CAPABILITY_REVISION,'sdc-support-capabilities-v1');
  assert.deepEqual(DIAGNOSTIC_IDS,['runtime.status.v1','notification.health.v1','connectivity.status.v1']);
  assert.equal(PURPOSE_CODES.length,5);assert.ok(Object.isFrozen(PURPOSE_CODES));assert.ok(Object.isFrozen(DIAGNOSTIC_IDS));
});
test('R4a CJSON and three staged hashes match independently generated public vectors',async()=>{
  const op=operation(),approval=clone(fixture.approval);
  assert.equal(canonical(op),fixture.vectors[0].payload_canonical);
  const draft=Object.fromEntries(Object.entries(op).filter(([key])=>!['approval_id','approval_hash','approved_by','payload_hash'].includes(key)));
  assert.equal(canonical(draft),fixture.intent_canonical);assert.equal(await hashIntent(draft),approval.intent_hash);assert.equal(await hashIntent(op),approval.intent_hash);
  const unsigned=clone(approval);delete unsigned.approval_hash;
  assert.equal(await hashApproval(unsigned),approval.approval_hash);assert.equal(await hashApproval(approval),approval.approval_hash);
  const noPayload=clone(op);delete noPayload.payload_hash;assert.equal(await hashPayload(noPayload),op.payload_hash);
  assert.equal(await actorRef({issuer:'https://synthetic.cloudflareaccess.com',subject:'synthetic-support'}),op.requested_by);
});
test('R4a CJSON rejects ambiguous numbers nonASCII unsupported types and cyclic values',()=>{
  for(const value of [NaN,Infinity,-Infinity,0.5,-0,Number.MAX_SAFE_INTEGER+1,undefined,1n,()=>{},'患者情報',{'nonascii鍵':1},new Date(),new Map()])invalid(()=>canonical(value));
  const cycle={};cycle.self=cycle;invalid(()=>canonical(cycle));
  const sparse=[];sparse.length=1;invalid(()=>canonical(sparse));
  assert.equal(canonical({z:'\\"',a:[null,true,1]}),'{"a":[null,true,1],"z":"\\\\\\\""}');
});
test('R4a CJSON never executes getters custom serializers or inherited properties',()=>{
  let called=0;const value={};Object.defineProperty(value,'x',{get(){called++;return 1;},enumerable:true});invalid(()=>canonical(value));
  invalid(()=>canonical({toJSON(){called++;return {};}}));invalid(()=>canonical(Object.create({inherited:1})));
  const symbolic={};symbolic[Symbol('secret')]=1;invalid(()=>canonical(symbolic));
  assert.equal(called,0);
});
test('R4a operation approval and grant accept strict raw JSON and exact object fields',()=>{
  const op=operation();assert.equal(validateOperation(op,opts),op);
  assert.equal(validateOperation(new TextEncoder().encode(canonical(op)),opts).device_id,op.device_id);
  assert.equal(validateApproval(fixture.approval,opts).approval_kind,'individual');assert.equal(validateGrant(grant(),opts).owner_generation,'9'.repeat(32));
  invalid(()=>validateTypedPayload('release',op,opts));
});
test('R4a raw JSON rejects duplicate escaped keys invalid UTF8 BOM and deep input',()=>{
  const text=canonical(operation());
  invalid(()=>validateOperation(text.replace('"type":"diagnostics.read"','"type":"diagnostics.read","t\\u0079pe":"diagnostics.read"'),opts));
  invalid(()=>validateOperation(new Uint8Array([255]),opts));invalid(()=>validateOperation('\ufeff'+text,opts));
  let deep=0;for(let i=0;i<10;i++)deep={child:deep};invalid(()=>canonical(deep));
});
test('R4a arbitrary paths commands URLs extra fields and restart are excluded',()=>{
  for(const change of [{type:'service.restart',params:{service_id:'mcs.standalone'}},{params:{diagnostic_id:'runtime.status.v1',path:'/synthetic'}},{params:{diagnostic_id:'unregistered'}},{shell:'synthetic'},{url:'https://synthetic.invalid'}])invalid(()=>validateOperation({...operation(),...change},opts));
  const alias=operation();alias.device=alias.device_id;delete alias.device_id;invalid(()=>validateOperation(alias,opts));
  const missing=operation();delete missing.realm_epoch;invalid(()=>validateOperation(missing,opts));
});
test('R4a scope consent capability and positive epochs are not supplied by defaults',()=>{
  for(const change of [{tenant:'tenant-a\n'},{device_id:'wrong'},{case_id:'wrong'},{environment:'other/path'},{realm_epoch:null},{policy_epoch:0},{device_epoch:0},{local_consent_epoch:0},{case_epoch:1.5},{policy_epoch:Number.MAX_SAFE_INTEGER+1},{consent_revision:'sdc-self-monitoring-v1'},{capability_revision:'unregistered'}])invalid(()=>validateOperation({...operation(),...change},opts));
});
test('R4a operation and grant deadlines have distinct limits with no HMAC clock grace',()=>{
  invalid(()=>validateOperation({...operation(),expires_at:fixture.now+1800001},opts));
  invalid(()=>validateGrant({...grant(),expires_at:fixture.now+30001},opts));
  invalid(()=>validateGrant(grant(),{now:fixture.now+30000}));
  assert.equal(validateGrant(grant(),{now:fixture.now+30000,allowExpired:true}).grant_id,grant().grant_id);
  invalid(()=>validateGrant(grant(),{now:fixture.now-1,allowExpired:true}));invalid(()=>validateOperation(operation(),{now:NaN}));
});
test('R4a intent binds every scope and epoch while approval metadata only affects payload hash',async()=>{
  const op=operation(),original=await hashIntent(op);
  for(const change of [{tenant:'tenant-b'},{installation:'other-installation'},{device_id:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'},{case_id:'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'},{environment:'other'},{audience:'sdc:other'},{realm_epoch:'another-realm'},{policy_epoch:2},{device_epoch:2},{local_consent_epoch:2},{case_epoch:2},{params:{diagnostic_id:'notification.health.v1'}},{expires_at:op.expires_at+1}])assert.notEqual(await hashIntent({...op,...change}),original);
  const changed={...op,approval_id:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',approved_by:'f'.repeat(64)};
  assert.equal(await hashIntent(changed),original);assert.notEqual(await hashPayload(changed),op.payload_hash);
  await assert.rejects(hashIntent({...op,unexpected:true}));const noScope=operation();delete noScope.environment;await assert.rejects(hashIntent(noScope));
});
test('R4a grant binds receipt admission owner generation and hashes in closed fields',()=>{
  for(const change of [{owner_generation:'owner/path'},{owner_generation:'A'.repeat(32)},{receipt_id:null},{admission_id:'wrong'},{payload_hash:'wrong'},{approval_hash:'wrong'},{unexpected:1}])invalid(()=>validateGrant({...grant(),...change},opts));
});
test('R4a fixed diagnostic results preserve unknown null without inventing evidence',()=>{
  for(const value of [runtime(),notification(),connectivity()])assert.equal(validateDiagnosticResult(value),value);
  const v=runtime();assert.equal(validateDiagnosticResult(canonical(v)).data.loaded_commit,null);
  v.data.mode='standalone';v.data.process='running';v.data.installed_commit='a'.repeat(40);v.observed_at=fixture.now-1000;v.status='observed';v.error_code='NONE';validateDiagnosticResult(v);
});
test('R4a diagnostic generation time is required and separate from an unknown or older witness',()=>{
  const unknown=runtime();assert.equal(validateDiagnosticResult(unknown).observed_at,null);assert.equal(unknown.generated_at,fixture.now);assert.equal(unknown.duration_ms,null);
  const old={...runtime(),observed_at:fixture.now-60000};assert.equal(validateDiagnosticResult(old).observed_at,fixture.now-60000);assert.equal(old.generated_at,fixture.now);
  const missing=runtime();delete missing.generated_at;invalid(()=>validateDiagnosticResult(missing));
  for(const generated_at of [null,-0,-1,0.5,Number.MAX_SAFE_INTEGER+1])invalid(()=>validateDiagnosticResult({...runtime(),generated_at}));
  for(const observed_at of [-0,-1,0.5,Number.MAX_SAFE_INTEGER+1,fixture.now+1])invalid(()=>validateDiagnosticResult({...runtime(),observed_at}));
});
test('R4a product versions reject synthetic private labels without stripping their suffixes',()=>{
  for(const key of ['installed_version','loaded_version']) {
    for(const version of ['1.2.3+private','1.2.3+synthetic-patient-0001','1.2.3-synthetic-patient-0001','1.2.3+SYNTHETIC_PATIENT_NAME'])invalid(()=>validateDiagnosticResult({...runtime(),data:{...runtime().data,[key]:version}}));
    for(const version of [null,'1.2.3','1.2.3rc1','1!2.3.post1.dev2'])validateDiagnosticResult({...runtime(),data:{...runtime().data,[key]:version}});
  }
});
test('R4a diagnostic fields cannot carry free exceptions secrets paths or arbitrary targets',()=>{
  for(const value of [{...runtime(),exception:'SYNTHETIC_PRIVATE_EXCEPTION'},{...notification(),data:{...notification().data,token:'synthetic'}},{...runtime(),data:{...runtime().data,path:'/synthetic'}},{...connectivity(),data:{...connectivity().data,target_id:'https://synthetic.invalid'}},{...notification(),data:{...notification().data,retry:'pending'}},{...runtime(),data:{...runtime().data,installed_version:'Python 3.14'}}])invalid(()=>validateDiagnosticResult(value));
  invalid(()=>validateDiagnosticResult({...runtime(),error_code:'arbitrary message'}));invalid(()=>validateDiagnosticResult({...runtime(),status:'observed'}));
  invalid(()=>validateDiagnosticResult({...runtime(),duration_ms:-0}));invalid(()=>validateDiagnosticResult({...runtime(),observed_at:Number.MAX_SAFE_INTEGER+1}));
});
test('R4a machine readable operation approval grant and result schemas keep every field closed',()=>{
  const opSchema=JSON.parse(readFileSync(new URL('../contracts/support/operation.schema.json',import.meta.url),'utf8'));
  const resultSchema=JSON.parse(readFileSync(new URL('../contracts/support/diagnostic-result.schema.json',import.meta.url),'utf8'));
  for(const [schema,value]of [[opSchema,operation()],[opSchema.$defs.approval,fixture.approval],[opSchema.$defs.grant,grant()]]) {
    assert.equal(schema.additionalProperties,false);assert.deepEqual(schema.required.slice().sort(),Object.keys(value).sort());
  }
  assert.equal(resultSchema.additionalProperties,false);assert.equal(resultSchema.oneOf.length,3);
  for(const variant of resultSchema.oneOf)assert.equal(variant.properties.data.additionalProperties,false);
  assert.ok(resultSchema.required.includes('generated_at'));assert.equal(resultSchema.properties.generated_at.maximum,Number.MAX_SAFE_INTEGER);
  assert.ok(resultSchema.properties.observed_at.anyOf.some(type=>type.type==='null'));
  const inventory=JSON.parse(readFileSync(new URL('../contracts/fleet/inventory.schema.json',import.meta.url),'utf8'));
  const publicVersion=inventory.properties.packages.items.properties.version;
  for(const key of ['installed_version','loaded_version']) {
    const schema=resultSchema.oneOf[0].properties.data.properties[key].anyOf.find(type=>type.type==='string');
    assert.equal(schema.pattern,publicVersion.pattern);assert.equal(schema.maxLength,publicVersion.maxLength);
  }
});

// An absent device generation is not a legacy or optional contract.
test('R4a every typed authorization requires the device epoch and binds it into staged hashes',async()=>{
  for(const [value,validate] of [[operation(),validateOperation],[clone(fixture.approval),validateApproval],[grant(),validateGrant]]){
    const missing=clone(value);delete missing.device_epoch;invalid(()=>validate(missing,opts));
    for(const device_epoch of [0,-1,0.5,Number.MAX_SAFE_INTEGER+1])invalid(()=>validate({...value,device_epoch},opts));
  }
  assert.notEqual(await hashIntent({...operation(),device_epoch:2}),await hashIntent(operation()));
  assert.notEqual(await hashApproval({...fixture.approval,device_epoch:2}),await hashApproval(fixture.approval));
  assert.notEqual(await hashPayload({...operation(),device_epoch:2}),await hashPayload(operation()));
});
