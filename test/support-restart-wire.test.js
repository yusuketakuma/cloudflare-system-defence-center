import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import {
  validateRestartIntent, validateRestartApproval, validateRestartPreview, validateRestartOperation,
  validateRestartGrant, validateRestartRegistration, validateRestartResult, validateRestartAcceptance,
  validateRestartControl, hashRestartIntent, hashRestartApproval, hashRestartChangeBinding,
  hashRestartPayload, validateRestartTypedPayload, validateRestartAuthorization,
  validateRestartLocalReceipt, hashRestartLocalReceipt, hashRestartPreview, validateRestartOutcome,
} from '../fleet/support/restart-wire.js';
import { validateOperation, validateConsentPreview, validateGrant } from '../fleet/support/contracts.js';

// Python-stdlib-generated synthetic records; no service registration, human action or owner is exercised.
const V=JSON.parse(readFileSync(new URL('../contracts/support/restart-wire-vectors.json',import.meta.url),'utf8'));
const OPTIONS={now:V.now},OTHER_ID='00000000-0000-4000-8000-000000000063',OTHER_GEN=OTHER_ID.replaceAll('-','');
const clone=value=>structuredClone(value);
const denied=error=>error.status>=400&&error.status<500;
const invalid=fn=>assert.throws(fn,denied);
const records={intent:validateRestartIntent,approval:validateRestartApproval,preview:validateRestartPreview,operation:validateRestartOperation,
  grant:validateRestartGrant,registration:validateRestartRegistration,result:validateRestartResult,acceptance:validateRestartAcceptance,localReceipt:validateRestartLocalReceipt};
const chain=(changes={})=>validateRestartAuthorization({...clone(V),...changes});
const cjson=value=>Array.isArray(value)?'['+value.map(cjson).join(',')+']':value&&typeof value==='object'?
  '{'+Object.keys(value).sort().map(key=>JSON.stringify(key)+':'+cjson(value[key])).join(',')+'}':JSON.stringify(value);
// Wire equality compares JSON content; strictJSON deliberately returns null-prototype records.
const assertWireEqual=(actual,expected,message)=>assert.equal(cjson(actual),cjson(expected),message);
const independentHash=value=>createHash('sha256').update(cjson(value),'ascii').digest('hex');
const intentFrom=operation=>{
  const value=clone(operation);
  for(const key of ['intent_hash','approval_id','approval_hash','approved_by','change_consent_id','change_binding_hash','local_change_receipt_id','change_accept_id','preview_id','preview_payload_hash','local_change_receipt_hash','payload_hash'])delete value[key];
  value.schema_version='sdc.support.restart-intent.v1';return value;
};

test('R4b wire synthetic positive records and eight control requests have their exact closed shapes',()=>{
  for(const [key,validate]of Object.entries(records)){const actual=validate(V[key],OPTIONS);assert.equal(Object.getPrototypeOf(actual),null);assertWireEqual(actual,V[key],key);}
  for(const [kind,value]of Object.entries(V.controls))assertWireEqual(validateRestartControl(kind,value,OPTIONS),value,kind);
  assert.equal(V.now,1792663200000);assert.equal(Object.keys(V.expected).length,15);
});

test('R4b wire does not accept old diagnostic payloads or widen existing R4a positive vectors',()=>{
  const old=JSON.parse(readFileSync(new URL('../contracts/support/signature-vectors.json',import.meta.url),'utf8'));
  const preview=JSON.parse(readFileSync(new URL('../contracts/support/consent-preview-vectors.json',import.meta.url),'utf8'));
  const validators={operation:validateOperation,'execution-grant':validateGrant,'consent-preview':validateConsentPreview};
  for(const purpose of ['operation','execution-grant','consent-preview']) {
    const fixture=purpose==='consent-preview'?preview:old,payload=fixture.vectors.find(value=>value.purpose===purpose).payload;
    assertWireEqual(validators[purpose](payload,{now:fixture.now}),payload);
    for(const validate of Object.values(records))invalid(()=>validate(payload,{now:fixture.now}));
  }
  invalid(()=>validateOperation(V.operation,OPTIONS));invalid(()=>validateGrant(V.grant,OPTIONS));invalid(()=>validateConsentPreview(V.preview,OPTIONS));
});

test('R4b wire rejects missing unknown private executable and ambiguous JSON fields at the boundary',()=>{
  for(const [name,validate]of Object.entries(records)) {
    for(const key of Object.keys(V[name])){const value=clone(V[name]);delete value[key];invalid(()=>validate(value,OPTIONS));}
    for(const key of ['patient_id','secret','raw_log','path','url','argv','shell'])invalid(()=>validate({...V[name],[key]:'synthetic-refused'},OPTIONS));
  }
  for(const [value,validate]of [[V.operation,validateRestartOperation],[V.preview,validateRestartPreview]]) {
    const text=JSON.stringify(value),bytes=new TextEncoder().encode(text);
    assertWireEqual(validate(bytes,OPTIONS),value);
    for(const raw of ['\ufeff'+text,new Uint8Array([0xef,0xbb,0xbf,...bytes]),new Uint8Array([255]),text.replace('{','{"product":"hermes-mcs",'),
      text.replace('{','{"pr\\u006fduct":"hermes-mcs",'),text+' trailing',' '.repeat(8193),'['.repeat(9)+'0'+']'.repeat(9)])invalid(()=>validate(raw,OPTIONS));
  }
  const value=clone(V.intent);value.issued_at=-0;invalid(()=>validateRestartIntent(value,OPTIONS));
  invalid(()=>validateRestartControl('grant',' '.repeat(16385),OPTIONS));
});

test('R4b wire hash DAG agrees with independent Python fixtures and explicit canonical projections',async()=>{
  assert.equal(await hashRestartIntent(V.intent),V.operation.intent_hash);assert.equal(independentHash(V.intent),V.operation.intent_hash);
  assert.deepEqual(intentFrom(V.operation),V.intent);
  const approval=clone(V.approval);delete approval.approval_hash;
  assert.equal(await hashRestartApproval(V.approval),V.approval.approval_hash);assert.equal(independentHash(approval),V.approval.approval_hash);
  const binding={schema_version:'sdc.support.restart-change-binding.v1',intent_hash:V.operation.intent_hash,approval_hash:V.approval.approval_hash,
    change_consent_id:V.preview.change_consent_id,claim_id:V.preview.claim_id,key_id:V.preview.key_id};
  assert.equal(independentHash(binding),V.operation.change_binding_hash);
  assert.equal(await hashRestartChangeBinding(V.preview),V.operation.change_binding_hash);
  assert.equal(await hashRestartChangeBinding(V.operation),V.operation.change_binding_hash);
  const operation=clone(V.operation);delete operation.payload_hash;
  assert.equal(await hashRestartPayload(V.operation),V.operation.payload_hash);assert.equal(independentHash(operation),V.operation.payload_hash);
  assert.equal(await hashRestartPreview(V.preview),V.operation.preview_payload_hash);assert.equal(independentHash(V.preview),V.operation.preview_payload_hash);
  const localReceipt=clone(V.localReceipt);delete localReceipt.receipt_hash;
  assert.equal(await hashRestartLocalReceipt(V.localReceipt),V.operation.local_change_receipt_hash);
  assert.equal(independentHash(localReceipt),V.operation.local_change_receipt_hash);
});

test('R4b change binding is noncircular and excludes transient preview IDs and windows without renewing authority',async()=>{
  assert.equal(await hashRestartApproval({...V.approval,approval_hash:'f'.repeat(64)}),V.approval.approval_hash);
  assert.equal(await hashRestartPayload({...V.operation,payload_hash:'f'.repeat(64)}),V.operation.payload_hash);
  assert.equal(await hashRestartLocalReceipt({...V.localReceipt,receipt_hash:'f'.repeat(64)}),V.operation.local_change_receipt_hash);
  const renewed={...clone(V.preview),preview_id:OTHER_ID,issued_at:V.now,not_before:V.now,expires_at:V.now+60000,change_binding_hash:'f'.repeat(64)};
  assert.equal(await hashRestartChangeBinding(renewed),V.preview.change_binding_hash);
  assert.notEqual(await hashRestartPreview({...renewed,change_binding_hash:V.preview.change_binding_hash}),V.operation.preview_payload_hash);
  assert.notEqual(await hashRestartChangeBinding({...V.preview,change_consent_id:OTHER_ID}),V.preview.change_binding_hash);
  assert.notEqual(await hashRestartIntent({...V.intent,requested_by:'c'.repeat(64)}),V.operation.intent_hash);
  assert.equal(V.acceptance.expires_at,Math.min(V.intent.expires_at,V.approval.expires_at));
});

test('R4b typed signature dispatch rejects hash substitution wrong purposes and independently tampered nested approval',async()=>{
  for(const [purpose,value]of [['restart-operation',V.operation],['restart-consent-preview',V.preview],['restart-execution-grant',V.grant]])assertWireEqual(await validateRestartTypedPayload(purpose,value,OPTIONS),value);
  for(const [purpose,value]of [['operation',V.operation],['consent-preview',V.preview],['restart-operation',V.preview],['restart-consent-preview',V.operation]])await assert.rejects(validateRestartTypedPayload(purpose,value,OPTIONS),denied);
  for(const key of ['intent_hash','change_binding_hash','payload_hash'])await assert.rejects(validateRestartTypedPayload('restart-operation',{...V.operation,[key]:'f'.repeat(64)},OPTIONS),denied);
  const preview=clone(V.preview);preview.approval.approved_by='c'.repeat(64);
  await assert.rejects(validateRestartTypedPayload('restart-consent-preview',preview,OPTIONS),denied);
});

test('R4b issued records enforce ordered safe lifetimes and a thirty-second grant without R1 clock grace',()=>{
  for(const [name,limit]of [['intent',1800000],['approval',1800000],['preview',300000],['operation',1800000],['grant',30000]]) {
    const validate=records[name],value=clone(V[name]);value.expires_at=value.issued_at+limit+1;invalid(()=>validate(value,OPTIONS));
    invalid(()=>validate({...V[name],not_before:V[name].expires_at},OPTIONS));
    invalid(()=>validate({...V[name],expires_at:V.now},OPTIONS));
    assertWireEqual(validate(V[name],{now:V[name].expires_at,allowExpired:true}),V[name]);
    for(const bad of [-0,-1,0.5,Infinity,Number.MAX_SAFE_INTEGER+1])invalid(()=>validate({...V[name],issued_at:bad},OPTIONS));
  }
  invalid(()=>validateRestartGrant(V.grant,{now:V.now+300000}));
  invalid(()=>validateRestartGrant({...V.grant,not_before:V.now+1},OPTIONS));
});

test('R4b authorization requires all fifteen independent expected fields including nested stable target',async()=>{
  for(const expected of [undefined,null,{},[]])await assert.rejects(chain({expected}),denied);
  for(const key of Object.keys(V.expected)) {
    const expected=clone(V.expected);delete expected[key];await assert.rejects(chain({expected}),denied,key);
  }
  for(const [key,value]of Object.entries({tenant:'tenant-b',installation:'other',device_id:OTHER_ID,environment:'other',case_id:OTHER_ID,claim_id:OTHER_ID,key_id:OTHER_ID,
    realm_epoch:'other-realm',policy_epoch:2,device_epoch:3,case_epoch:4,local_consent_epoch:5,service_revision:2,params:{...V.expected.params,expected_runtime_generation:OTHER_GEN}}))
    await assert.rejects(chain({expected:{...V.expected,[key]:value}}),denied,key);
  await assert.rejects(chain({expected:{...V.expected,unexpected:true}}),denied);
});

test('R4b authorization joins individual approval accepted receipt current registry and fresh preflight with or without a grant',async()=>{
  const admitted=await chain({grant:null,admission:null});assert.equal(admitted.grant,null);
  const granted=await chain();assertWireEqual(granted.operation,V.operation);assertWireEqual(granted.grant,V.grant);
  assert.equal(granted.approval.approval_kind,'individual');assert.equal(granted.acceptance.local_change_receipt_id,V.operation.local_change_receipt_id);
  await assert.rejects(chain({approval:{...V.approval,approval_kind:'preauthorized'}}),denied);
  await assert.rejects(chain({approval:{...V.approval,expires_at:V.intent.expires_at+1}}),denied);
});

test('R4b current service registry independently rejects revocation wrong target epochs profile revision and expiry',async()=>{
  for(const change of [{state:'revoked'},{tenant:'tenant-b'},{installation:'other'},{device_id:OTHER_ID},{environment:'other'},
    {realm_epoch:'other-realm'},{policy_epoch:2},{device_epoch:3},{service_revision:2},{service_id:'unknown.service'},
    {effects_profile:'mcs.standalone.restart.v2'},{not_before:V.now+1},{expires_at:V.now}])await assert.rejects(chain({registration:{...V.registration,...change}}),denied);
});

test('R4b fresh owner witness cannot be replaced by an old future dead updating or different-generation snapshot',async()=>{
  for(const change of [{observed_at:V.now-15001},{observed_at:V.now+1},{runtime_generation:OTHER_GEN},{owner_alive:false},
    {update_in_progress:true},{command_intake_in_progress:true},{restarting:true},{environment:'other'}])await assert.rejects(chain({preflight:{...V.preflight,...change}}),denied);
  const changed={...clone(V.controls.grant),preflight:{...V.preflight,update_in_progress:true}};
  assertWireEqual(validateRestartControl('grant',changed,OPTIONS),changed);
  await assert.rejects(chain({preflight:changed.preflight}),denied);
});

test('R4b acceptance binds every individual-change receipt field and cannot extend immutable authority',async()=>{
  for(const key of ['accept_id','preview_id','operation_id','change_consent_id','local_change_receipt_id'])await assert.rejects(chain({acceptance:{...V.acceptance,[key]:OTHER_ID}}),denied,key);
  await assert.rejects(chain({acceptance:{...V.acceptance,change_binding_hash:'f'.repeat(64)}}),denied);
  for(const key of ['preview_payload_hash','local_change_receipt_hash'])await assert.rejects(chain({acceptance:{...V.acceptance,[key]:'f'.repeat(64)}}),denied,key);
  await assert.rejects(chain({acceptance:{...V.acceptance,expires_at:Math.min(V.intent.expires_at,V.approval.expires_at)+1}}),denied);
  await assert.rejects(chain({acceptance:{...V.acceptance,expires_at:V.now}}),denied);
  const preview={...clone(V.preview),expires_at:V.approval.expires_at+1};
  invalid(()=>validateRestartPreview(preview,OPTIONS));
});

test('R4b a persisted local change receipt binds the entire verified preview rather than only the stable change hash',async()=>{
  for(const localReceipt of [null,undefined,{}])await assert.rejects(chain({localReceipt}),denied);
  for(const key of ['preview_payload_hash','receipt_hash','intent_hash','approval_hash','change_binding_hash'])await assert.rejects(chain({localReceipt:{...V.localReceipt,[key]:'f'.repeat(64)}}),denied,key);
  for(const change of [{preview_id:OTHER_ID},{local_change_receipt_id:OTHER_ID},{change_accept_id:OTHER_ID},
    {confirmed_at:V.preview.not_before-1},{confirmed_at:V.preview.expires_at},{confirmed_at:V.acceptance.accepted_at+1}])await assert.rejects(chain({localReceipt:{...V.localReceipt,...change}}),denied);
  const preview={...clone(V.preview),preview_id:OTHER_ID},preview_payload_hash=await hashRestartPreview(preview);
  const operation={...V.operation,preview_id:OTHER_ID,preview_payload_hash};operation.payload_hash=await hashRestartPayload(operation);
  const grant={...V.grant,preview_id:OTHER_ID,preview_payload_hash,payload_hash:operation.payload_hash};
  const acceptance={...V.acceptance,preview_id:OTHER_ID,preview_payload_hash};
  assert.equal(await hashRestartChangeBinding(preview),V.preview.change_binding_hash);
  await assert.rejects(chain({preview,operation,grant,acceptance}),denied);
});

test('R4b an already accepted preview can expire while current operation approval ACK and registry remain valid',async()=>{
  const now=V.preview.expires_at+1,preflight={...V.preflight,observed_at:now};
  invalid(()=>validateRestartPreview(V.preview,{now}));
  const observed=await chain({now,preflight,grant:null,admission:null});assert.equal(observed.acceptance.accepted_at,V.acceptance.accepted_at);
  const grant={...V.grant,issued_at:now,not_before:now,expires_at:now+30000};
  assertWireEqual((await chain({now,preflight,grant})).grant,grant);
  await assert.rejects(chain({now:V.acceptance.expires_at,preflight:{...preflight,observed_at:V.acceptance.expires_at},grant:null,admission:null}),denied);
});

test('R4b acceptance time must be inside the original preview window before grant and cannot be future or renewed',async()=>{
  for(const accepted_at of [V.preview.not_before-1,V.preview.expires_at,V.now+1,V.acceptance.expires_at])await assert.rejects(chain({acceptance:{...V.acceptance,accepted_at}}),denied);
  const grant={...V.grant,issued_at:V.acceptance.accepted_at-1,not_before:V.acceptance.accepted_at-1,expires_at:V.now+1000};
  await assert.rejects(chain({grant}),denied);
  const ack=clone(V.acceptance);delete ack.accepted_at;invalid(()=>validateRestartAcceptance(ack,OPTIONS));
});

test('R4b cross-record checks snapshot independent authority and every record before asynchronous hashing',async()=>{
  const deniedBundle=clone(V);deniedBundle.expected.tenant='tenant-b';
  const rejected=validateRestartAuthorization(deniedBundle);deniedBundle.expected.tenant=V.expected.tenant;
  await assert.rejects(rejected,denied);
  const validBundle=clone(V),accepted=validateRestartAuthorization(validBundle);
  validBundle.preview.params.effects_profile='changed';validBundle.registration.state='revoked';validBundle.admission.owner_generation='ef'.repeat(16);
  const result=await accepted;assertWireEqual(result.preview,V.preview);assertWireEqual(result.registration,V.registration);assertWireEqual(result.grant,V.grant);
  const outcomeOptions={operation:clone(V.operation),grant:clone(V.grant),registration:clone(V.registration),admission:clone(V.admission),now:V.now};
  const outcome=validateRestartOutcome(V.result,outcomeOptions);outcomeOptions.registration.causal_evidence_supported=false;
  assertWireEqual(await outcome,V.result);
});

test('R4b tracking deadline is fixed at first accept even when the other permissions last longer',async()=>{
  const v=clone(V);v.intent.expires_at=V.now+1600000;
  const intent_hash=await hashRestartIntent(v.intent);
  Object.assign(v.approval,{intent_hash,expires_at:V.now+1500000});v.approval.approval_hash=await hashRestartApproval(v.approval);
  Object.assign(v.preview,{intent:v.intent,approval:v.approval,intent_hash});v.preview.change_binding_hash=await hashRestartChangeBinding(v.preview);
  const preview_payload_hash=await hashRestartPreview(v.preview);
  Object.assign(v.localReceipt,{intent_hash,approval_hash:v.approval.approval_hash,change_binding_hash:v.preview.change_binding_hash,preview_payload_hash,expires_at:v.approval.expires_at});
  v.localReceipt.receipt_hash=await hashRestartLocalReceipt(v.localReceipt);
  Object.assign(v.operation,v.intent,{schema_version:'sdc.support.restart-operation.v1',intent_hash,approval_hash:v.approval.approval_hash,change_binding_hash:v.preview.change_binding_hash,preview_payload_hash,local_change_receipt_hash:v.localReceipt.receipt_hash});
  v.operation.payload_hash=await hashRestartPayload(v.operation);
  Object.assign(v.acceptance,{change_binding_hash:v.preview.change_binding_hash,preview_payload_hash,local_change_receipt_hash:v.localReceipt.receipt_hash,expires_at:v.localReceipt.expires_at});
  const deadline=v.acceptance.accepted_at+v.intent.completion_timeout_ms,now=deadline-1000;
  Object.assign(v.grant,{intent_hash,payload_hash:v.operation.payload_hash,approval_hash:v.approval.approval_hash,change_binding_hash:v.preview.change_binding_hash,preview_payload_hash,local_change_receipt_hash:v.localReceipt.receipt_hash,issued_at:now,not_before:now,expires_at:deadline});
  v.preflight.observed_at=now;
  assertWireEqual((await validateRestartAuthorization({...v,now})).grant,v.grant);
  await assert.rejects(validateRestartAuthorization({...v,now,grant:{...v.grant,expires_at:deadline+1}}),denied);
});

test('R4b grant requires independently durable admission and never substitutes the managed runtime generation',async()=>{
  for(const admission of [null,undefined,{}, {...V.admission,extra:true}])await assert.rejects(chain({admission}),denied);
  for(const change of [{receipt_id:OTHER_ID},{admission_id:OTHER_ID},{owner_generation:V.operation.params.expected_runtime_generation}])await assert.rejects(chain({admission:{...V.admission,...change}}),denied);
  for(const change of [{receipt_id:OTHER_ID},{admission_id:OTHER_ID},{owner_generation:'ef'.repeat(16)},{expires_at:V.now},
    {issued_at:V.now-30000,not_before:V.now-30000,expires_at:V.now+1}])await assert.rejects(chain({grant:{...V.grant,...change}}),denied);
});

test('R4b restart result success needs complete ordered causal handoff and readiness evidence',()=>{
  assertWireEqual(validateRestartResult(V.result,OPTIONS),V.result);
  for(const key of ['start_receipt_id','started_at','drain_completed_at','old_owner_exit_at','handoff_receipt_id','handoff_parent_receipt_id','successor_runtime_generation','ready_observed_at','supervisor_launch_id','successor_launch_id'])invalid(()=>validateRestartResult({...V.result,[key]:null},OPTIONS));
  for(const change of [{generated_at:V.now+1},{ready_observed_at:V.result.old_owner_exit_at-1},{handoff_parent_receipt_id:OTHER_ID},
    {successor_runtime_generation:V.operation.params.expected_runtime_generation},{supervisor_launch_id:OTHER_ID},{readiness:'unknown'}])invalid(()=>validateRestartResult({...V.result,...change},OPTIONS));
  const unknown={...V.result,start_receipt_id:null,started_at:null,drain_completed_at:null,old_owner_exit_at:null,handoff_receipt_id:null,
    handoff_parent_receipt_id:null,successor_runtime_generation:null,ready_observed_at:null,supervisor_launch_id:null,successor_launch_id:null,readiness:'unknown',error_code:'RESULT_UNKNOWN'};
  assertWireEqual(validateRestartResult(unknown,OPTIONS),unknown);
});

test('R4b successful outcome binds the actual grant target revision and independently registered causal capability',async()=>{
  const options={operation:V.operation,grant:V.grant,registration:V.registration,admission:V.admission,now:V.now};
  assertWireEqual(await validateRestartOutcome(V.result,options),V.result);
  for(const change of [{grant_id:OTHER_ID},{operation_id:OTHER_ID},{payload_hash:'f'.repeat(64)},{receipt_id:OTHER_ID},{service_revision:2},
    {params:{...V.result.params,expected_runtime_generation:OTHER_GEN}}])await assert.rejects(Promise.resolve().then(()=>validateRestartOutcome({...V.result,...change},options)),denied);
  const registration={...V.registration,causal_evidence_supported:false};
  assert.equal((await chain({registration})).registration.causal_evidence_supported,false);
  await assert.rejects(Promise.resolve().then(()=>validateRestartOutcome(V.result,{...options,registration})),denied);
  const unknown={...V.result,start_receipt_id:null,started_at:null,drain_completed_at:null,old_owner_exit_at:null,handoff_receipt_id:null,
    handoff_parent_receipt_id:null,successor_runtime_generation:null,ready_observed_at:null,supervisor_launch_id:null,successor_launch_id:null,readiness:'unknown',error_code:'RESULT_UNKNOWN'};
  assertWireEqual(await validateRestartOutcome(unknown,{...options,registration}),unknown);
});

test('R4b report control binds exact operation payload receipt and generation time without completing unknown',()=>{
  const report=clone(V.controls.report);
  for(const change of [{operation_id:OTHER_ID},{payload_hash:'f'.repeat(64)},{receipt_id:OTHER_ID},{observed_at:V.now-1},{state:'running'}])invalid(()=>validateRestartControl('report',{...report,...change},OPTIONS));
  invalid(()=>validateRestartControl('report',{...report,result:null},OPTIONS));
  const unknown={...report,state:'unknown',result:null};assertWireEqual(validateRestartControl('report',unknown,OPTIONS),unknown);
  invalid(()=>validateRestartControl('inspection',{...V.controls.inspection,case_id:OTHER_ID},OPTIONS));
  for(const [kind,value]of Object.entries(V.controls)) {
    invalid(()=>validateRestartControl(kind,{...value,extra:1},OPTIONS));
    for(const key of Object.keys(value)){const changed=clone(value);delete changed[key];invalid(()=>validateRestartControl(kind,changed,OPTIONS));}
  }
  invalid(()=>validateRestartControl('unknown',report,OPTIONS));
});

test('R4b wire schema records remain closed and every local or sibling reference resolves without claiming full schema validation',()=>{
  const path=new URL('../contracts/support/restart-wire.schema.json',import.meta.url),schema=JSON.parse(readFileSync(path,'utf8'));
  assert.equal(schema.oneOf.length,17);
  for(const [name,value]of Object.entries({...Object.fromEntries(Object.keys(records).map(key=>[key==='localReceipt'?'local_receipt':key,V[key]])),...Object.fromEntries(Object.entries(V.controls).map(([key,value])=>['control_'+key,value]))})) {
    const definition=schema.$defs[name];assert.equal(definition.additionalProperties,false);
    assert.deepEqual([...definition.required].sort(),Object.keys(value).sort(),name);
    assert.deepEqual(Object.keys(definition.properties).sort(),Object.keys(value).sort(),name);
  }
  const refs=new Set();
  function visit(value,base) {
    if(!value||typeof value!=='object')return;
    if(value.$ref) {
      const [file,pointer='']=value.$ref.split('#'),url=file?new URL(file,base):base;let target=JSON.parse(readFileSync(url,'utf8'));
      for(const key of pointer.split('/').slice(1))target=target[key.replaceAll('~1','/').replaceAll('~0','~')];
      assert.notEqual(target,undefined,value.$ref);
      const id=url.href+'#'+pointer;if(!refs.has(id)){refs.add(id);visit(target,url);}
    }
    for(const child of Object.values(value))visit(child,base);
  }
  visit(schema,path);
});
