import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { validateRestartPlan, validateRestartPreflight } from '../fleet/support/restart-contracts.js';
import { validateOperation } from '../fleet/support/contracts.js';

// Synthetic owner witnesses only; these fixtures do not register a remotely restartable service.
const NOW=1792663200000,GEN='11111111-1111-4111-8111-111111111111'.replaceAll('-',''),NEXT_GEN='55555555-5555-4555-9555-555555555555'.replaceAll('-','');
const target={tenant:'tenant-a',installation:'installation-a',device_id:'22222222-2222-4222-8222-222222222222',environment:'synthetic',case_id:'33333333-3333-4333-8333-333333333333'};
const plan=(changes={})=>({schema_version:'sdc.support.restart-plan.v1',product:'hermes-mcs',...target,type:'service.restart',params:{service_id:'mcs.standalone',expected_runtime_generation:GEN,effects_profile:'mcs.standalone.restart.v1'},...changes});
const preflight=(changes={})=>({schema_version:'sdc.support.restart-preflight.v1',product:'hermes-mcs',...target,service_id:'mcs.standalone',runtime_generation:GEN,started_at:NOW-60000,observed_at:NOW,owner_alive:true,update_in_progress:false,command_intake_in_progress:false,restarting:false,...changes});
const planOptions=(changes={})=>({expected:{...target},...changes});
const preflightOptions=(changes={})=>({now:NOW,expected:{...target},plan:plan(),...changes});
const invalid=fn=>assert.throws(fn,error=>error.status===400&&error.code==='SUPPORT_INVALID_RESTART_CONTRACT');
const conflict=fn=>assert.throws(fn,error=>error.status===409&&error.code==='SUPPORT_RESTART_TARGET_CONFLICT');
const stale=fn=>assert.throws(fn,error=>error.status===409&&error.code==='SUPPORT_RESTART_STALE');
const notReady=fn=>assert.throws(fn,error=>error.status===409&&error.code==='SUPPORT_RESTART_NOT_READY');

test('R4b restart plan is stable target metadata requiring an independent exact five-field expected scope',()=>{
  assert.equal(validateRestartPlan(plan(),planOptions()).params.expected_runtime_generation,GEN);
  for(const opts of [undefined,{},planOptions({expected:undefined}),planOptions({expected:null}),planOptions({expected:[]}),planOptions({expected:{...target,extra:true}})])invalid(()=>validateRestartPlan(plan(),opts));
  for(const key of Object.keys(target)){const expected={...target};delete expected[key];invalid(()=>validateRestartPlan(plan(),planOptions({expected})));}
  invalid(()=>validateRestartPlan(plan(),planOptions({expected:{...target,tenant:'../tenant-a'}})));
});

test('R4b plan and witness cannot select another tenant installation device environment or case',()=>{
  const other={tenant:'tenant-b',installation:'installation-b',device_id:'66666666-6666-4666-8666-666666666666',environment:'other',case_id:'77777777-7777-4777-8777-777777777777'};
  for(const [key,value]of Object.entries(other)) {
    conflict(()=>validateRestartPlan(plan({[key]:value}),planOptions()));
    conflict(()=>validateRestartPreflight(preflight({[key]:value}),preflightOptions()));
  }
});

test('R4b plan rejects missing or additional root and params fields without accepting commands or free data',()=>{
  for(const key of Object.keys(plan())){const value=plan();delete value[key];invalid(()=>validateRestartPlan(value,planOptions()));}
  for(const key of Object.keys(plan().params)){const value=plan();delete value.params[key];invalid(()=>validateRestartPlan(value,planOptions()));}
  for(const field of ['patient_id','patient_name','raw_log','path','url','label','pid','argv','shell','approved_by','payload_hash','local_receipt_id','operation_id']) {
    invalid(()=>validateRestartPlan({...plan(),[field]:'synthetic-not-collected'},planOptions()));
    invalid(()=>validateRestartPlan(plan({params:{...plan().params,[field]:'synthetic-not-collected'}}),planOptions()));
  }
});

test('R4b plan accepts only the fixed service effects profile and hyphenless lowercase UUIDv4 runtime generation',()=>{
  for(const change of [{schema_version:'sdc.support.operation.v1'},{product:'other'},{type:'diagnostics.read'},{type:'shell.execute'}])invalid(()=>validateRestartPlan(plan(change),planOptions()));
  for(const change of [{service_id:'synthetic.unregistered'},{service_id:'../service'},{effects_profile:'synthetic.unregistered'},{effects_profile:'mcs.standalone.restart.v2'}])invalid(()=>validateRestartPlan(plan({params:{...plan().params,...change}}),planOptions()));
  for(const expected_runtime_generation of ['1'.repeat(32),'a'.repeat(32),GEN.slice(1),GEN+'0','11111111-1111-4111-8111-111111111111','AAAAAAAAAAAA4AAA8AAAAAAAAAAAAAAA',GEN.slice(0,16)+'7'+GEN.slice(17)])invalid(()=>validateRestartPlan(plan({params:{...plan().params,expected_runtime_generation}}),planOptions()));
});

test('R4b plan and preflight accept strict UTF8 JSON but reject BOM invalid bytes duplicates oversized or deep input',()=>{
  for(const [value,validate,opts]of [[plan(),validateRestartPlan,planOptions()],[preflight(),validateRestartPreflight,preflightOptions()]]) {
    const text=JSON.stringify(value),bytes=new TextEncoder().encode(text);
    assert.equal(validate(text,opts).schema_version,value.schema_version);assert.equal(validate(bytes,opts).schema_version,value.schema_version);
    for(const raw of [text.replace('{','{"product":"hermes-mcs",'),text.replace('{','{"pr\\u006fduct":"hermes-mcs",'),'\ufeff'+text,new Uint8Array([0xef,0xbb,0xbf,...bytes]),new Uint8Array([255]),new Uint8Array([0xc0,0xaf]),new Uint8Array([0xff,0xfe,123,0]),text+' trailing','null','[]',' '.repeat(16385),'['.repeat(9)+'0'+']'.repeat(9)])invalid(()=>validate(raw,opts));
  }
});

test('R4b ASCII metadata rejects accessors custom serializers prototypes and nonASCII identifiers without executing them',()=>{
  let invoked=false;const value=plan();Object.defineProperty(value.params,'effects_profile',{enumerable:true,get(){invoked=true;return 'mcs.standalone.restart.v1';}});
  invalid(()=>validateRestartPlan(value,planOptions()));assert.equal(invoked,false);
  invalid(()=>validateRestartPlan({...plan(),toJSON(){invoked=true;return plan();}},planOptions()));assert.equal(invoked,false);
  invalid(()=>validateRestartPlan(Object.assign(Object.create({synthetic:true}),plan()),planOptions()));
  invalid(()=>validateRestartPlan(plan({tenant:'非ASCII'}),planOptions()));
  invalid(()=>validateRestartPreflight(preflight({runtime_generation:'非ASCII'}),preflightOptions()));
});

test('R4b preflight requires every closed witness field validated plan expected scope and explicit valid now',()=>{
  for(const key of Object.keys(preflight())){const value=preflight();delete value[key];invalid(()=>validateRestartPreflight(value,preflightOptions()));}
  for(const opts of [undefined,{},preflightOptions({plan:undefined}),preflightOptions({plan:null}),preflightOptions({expected:undefined}),preflightOptions({expected:{...target,extra:true}})])invalid(()=>validateRestartPreflight(preflight(),opts));
  for(const now of [undefined,null,-1,-0,0.5,NaN,Infinity,Number.MAX_SAFE_INTEGER+1])invalid(()=>validateRestartPreflight(preflight(),preflightOptions({now})));
  invalid(()=>validateRestartPreflight({...preflight(),status:'healthy'},preflightOptions()));
});

test('R4b preflight freshness includes zero and exactly fifteen seconds but rejects stale or future witnesses',()=>{
  const zero=preflight({started_at:0,observed_at:0});validateRestartPreflight(zero,preflightOptions({now:0}));
  validateRestartPreflight(preflight({observed_at:NOW-15000}),preflightOptions());
  stale(()=>validateRestartPreflight(preflight({observed_at:NOW-15001}),preflightOptions()));
  stale(()=>validateRestartPreflight(preflight({observed_at:NOW+1}),preflightOptions()));
  stale(()=>validateRestartPreflight(preflight({started_at:NOW+1}),preflightOptions()));
  stale(()=>validateRestartPreflight(preflight({started_at:NOW,observed_at:NOW-1}),preflightOptions()));
  for(const value of [-1,-0,0.5,NaN,Infinity,Number.MAX_SAFE_INTEGER+1])for(const field of ['started_at','observed_at'])invalid(()=>validateRestartPreflight(preflight({[field]:value}),preflightOptions()));
});

test('R4b readiness fails closed for dead owner update command intake and an already restarting runtime',()=>{
  for(const change of [{owner_alive:false},{update_in_progress:true},{command_intake_in_progress:true},{restarting:true}])notReady(()=>validateRestartPreflight(preflight(change),preflightOptions()));
  for(const field of ['owner_alive','update_in_progress','command_intake_in_progress','restarting'])for(const value of [null,0,1,'false','true',undefined])invalid(()=>validateRestartPreflight(preflight({[field]:value}),preflightOptions()));
  assert.equal(validateRestartPreflight(preflight(),preflightOptions()).owner_alive,true);
});

test('R4b preflight must match the planned runtime generation and rejects malformed or unregistered targets',()=>{
  conflict(()=>validateRestartPreflight(preflight({runtime_generation:NEXT_GEN}),preflightOptions()));
  conflict(()=>validateRestartPreflight(preflight(),preflightOptions({plan:plan({params:{...plan().params,expected_runtime_generation:NEXT_GEN}})})));
  for(const change of [{product:'other'},{service_id:'synthetic.unregistered'},{runtime_generation:'f'.repeat(32)},{runtime_generation:GEN+'0'},{schema_version:'sdc.support.restart-plan.v1'}])invalid(()=>validateRestartPreflight(preflight(change),preflightOptions()));
});

test('R4b a stable plan requires newly acquired same-generation witnesses after approval delay',()=>{
  const stable=plan(),later=NOW+1800000;validateRestartPlan(stable,planOptions());
  stale(()=>validateRestartPreflight(preflight(),preflightOptions({now:later,plan:stable})));
  const fresh=preflight({observed_at:later});assert.equal(validateRestartPreflight(fresh,preflightOptions({now:later,plan:stable})).runtime_generation,GEN);
  assert.equal(stable.params.expected_runtime_generation,GEN);
});

test('R4b runtime generation never substitutes for the separate operation admission owner_generation token',()=>{
  invalid(()=>validateRestartPlan({...plan(),owner_generation:GEN},planOptions()));
  invalid(()=>validateRestartPlan(plan({params:{service_id:'mcs.standalone',owner_generation:GEN,effects_profile:'mcs.standalone.restart.v1'}}),planOptions()));
  invalid(()=>validateRestartPreflight({...preflight(),owner_generation:GEN},preflightOptions()));
  const value=preflight();delete value.runtime_generation;value.owner_generation=GEN;invalid(()=>validateRestartPreflight(value,preflightOptions()));
});

test('R4b metadata does not widen the existing R4a signed operation validator or consume its positive vectors',()=>{
  const vectors=JSON.parse(readFileSync(new URL('../contracts/support/signature-vectors.json',import.meta.url),'utf8'));
  const operation=vectors.vectors.find(vector=>vector.purpose==='operation').payload;
  assert.equal(validateOperation(operation,{now:vectors.now}).type,'diagnostics.read');
  invalid(()=>validateRestartPlan(operation,planOptions()));
  assert.throws(()=>validateOperation(plan(),{now:NOW}),error=>error.status===400);
});

test('R4b machine schema keeps plan params witness and expected scope closed and resolves every local reference',()=>{
  const path=new URL('../contracts/support/restart-plan.schema.json',import.meta.url),schema=JSON.parse(readFileSync(path,'utf8'));
  for(const [definition,value]of [[schema,plan()],[schema.properties.params,plan().params],[schema.$defs.preflight,preflight()],[schema.$defs.expected_scope,target]]) {
    assert.equal(definition.additionalProperties,false);assert.deepEqual([...definition.required].sort(),Object.keys(value).sort());assert.deepEqual([...definition.required].sort(),Object.keys(definition.properties).sort());
  }
  assert.equal(schema.properties.params.properties.service_id.const,'mcs.standalone');assert.equal(schema.properties.type.const,'service.restart');
  assert.equal(schema.properties.params.properties.effects_profile.const,'mcs.standalone.restart.v1');
  assert.equal(schema.properties.params.properties.expected_runtime_generation.$ref,'#/$defs/runtime_generation');assert.equal(schema.$defs.preflight.properties.runtime_generation.$ref,'#/$defs/runtime_generation');
  assert.match(GEN,new RegExp(schema.$defs.runtime_generation.pattern));assert.doesNotMatch('a'.repeat(32),new RegExp(schema.$defs.runtime_generation.pattern));
  for(const field of ['owner_alive','update_in_progress','command_intake_in_progress','restarting'])assert.deepEqual(schema.$defs.preflight.properties[field],{type:'boolean'});
  assert.deepEqual(schema.$defs.timestamp.type,'integer');assert.equal(schema.$defs.timestamp.minimum,0);assert.equal(schema.$defs.timestamp.maximum,Number.MAX_SAFE_INTEGER);
  function visit(value,base) {
    if(!value||typeof value!=='object')return;
    if(value.$ref) {
      const [file,pointer='']=value.$ref.split('#'),url=file?new URL(file,base):base;let target=JSON.parse(readFileSync(url,'utf8'));
      for(const key of pointer.split('/').slice(1))target=target[key.replaceAll('~1','/').replaceAll('~0','~')];assert.notEqual(target,undefined,value.$ref);
    }
    for(const child of Object.values(value))visit(child,base);
  }
  visit(schema,path);
});
