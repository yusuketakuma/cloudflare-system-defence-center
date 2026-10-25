import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { canonical } from '../fleet/support/contracts.js';
import { CONFIG_PURPOSES, CONFIG_EXPECTED_FIELDS, CONFIG_LIMITS, CONFIG_PROFILES, CONFIG_STATES, CONFIG_ERROR_CODES, CONFIG_REPORT_STATES,
  configSlotHeld,validateConfigIntent,validateConfigApproval,validateConfigTypedPayload,validateConfigConsentPreview,validateConfigLocalChangeReceipt,validateConfigAcceptance,
  validateConfigAdmission,validateConfigAuthorizationChain,validateConfigOutcome,validateConfigControl,validateConfigAdmin,validateConfigChanges,validateConfigWitness,
  hashConfigIntent,hashConfigApproval,hashConfigPayload,hashConfigPreview,hashConfigLocalChangeReceipt,hashConfigAcceptance,hashConfigAdmission,hashConfigGrant,hashConfigOutcome } from '../fleet/support/config-wire.js';

const schema=JSON.parse(readFileSync(new URL('../contracts/support/config-wire.schema.json',import.meta.url),'utf8'));
const fixture=JSON.parse(readFileSync(new URL('../contracts/support/config-wire-vectors.json',import.meta.url),'utf8'));
const NOW=fixture.now,clone=structuredClone,object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v),equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
// The existing closed JSON-Schema keyword subset; cross-record hashes/times belong to the real runtime validator below.
function matches(d,v) {
  if(d.$ref)return matches(schema.$defs[d.$ref.split('/').pop()],v);
  if('const'in d&&!equal(v,d.const))return false;if(d.enum&&!d.enum.some(e=>equal(v,e)))return false;
  if(d.oneOf&&d.oneOf.filter(e=>matches(e,v)).length!==1)return false;if(d.allOf&&!d.allOf.every(e=>matches(e,v)))return false;
  if(d.type){const ok={object:object(v),array:Array.isArray(v),string:typeof v==='string',integer:Number.isInteger(v),boolean:typeof v==='boolean',null:v===null}[d.type];if(!ok)return false;}
  if(typeof v==='number'&&(d.minimum!==undefined&&v<d.minimum||d.maximum!==undefined&&v>d.maximum))return false;
  if(typeof v==='string'&&d.pattern&&!new RegExp(d.pattern).test(v))return false;
  if(Array.isArray(v)&&(d.minItems!==undefined&&v.length<d.minItems||d.maxItems!==undefined&&v.length>d.maxItems||d.items&&!v.every(x=>matches(d.items,x))))return false;
  if(object(v)){if(d.required?.some(k=>!Object.hasOwn(v,k)))return false;if(d.additionalProperties===false&&Object.keys(v).some(k=>!Object.hasOwn(d.properties??{},k)))return false;
    if(Object.entries(d.properties??{}).some(([k,e])=>Object.hasOwn(v,k)&&!matches(e,v[k])))return false;}
  return true;
}
const value=name=>clone(fixture.positive.find(e=>e.name===name).value),intent=value('Intent'),approval=value('Approval'),preview=value('Consent preview'),receipt=value('Local change receipt'),acceptance=value('Acceptance ACK'),operation=value('Operation'),admission=value('Durable admission'),grant=value('Grant');
const receiptOptions={now:NOW,preview,intent,approval},ackOptions={...receiptOptions,receipt},outcomeOptions={now:NOW,operation,admission,grant};
const runtime={Intent:v=>validateConfigIntent(v,{now:NOW}),Approval:v=>validateConfigApproval(v,{now:NOW,intent}),
  ConsentPreview:(v,p)=>validateConfigTypedPayload(p,v,{now:NOW}),Operation:(v,p)=>validateConfigTypedPayload(p,v,{now:NOW}),ExecutionGrant:(v,p)=>validateConfigTypedPayload(p,v,{now:NOW}),
  LocalChangeReceipt:v=>validateConfigLocalChangeReceipt(v,receiptOptions),Acceptance:v=>validateConfigAcceptance(v,ackOptions),Admission:v=>validateConfigAdmission(v,{now:NOW,operation}),
  AuthorizationChain:v=>validateConfigAuthorizationChain(v,{now:NOW}),Report:v=>validateConfigOutcome(v,outcomeOptions),Admit:v=>validateConfigControl('admit',v),Propose:v=>validateConfigAdmin('propose',v)};
const accepts=async e=>{try{await runtime[e.definition](e.value,e.purpose);return true;}catch{return false;}};

test('R4c-2 wire vectors match their closed definitions and runtime relationships',async()=>{
  assert.equal(fixture.positive.length,20);assert.equal(fixture.negative.length,46);
  for(const e of fixture.positive){assert.equal(matches(schema.$defs[e.definition],e.value),true,e.name);assert.equal(await accepts(e),true,e.name);}
  for(const e of fixture.negative)assert.equal(await accepts(e),false,e.name);
  (function closed(v){if(!v||typeof v!=='object')return;if(v.type==='object'){assert.equal(v.additionalProperties,false);assert.deepEqual([...v.required].sort(),Object.keys(v.properties).sort());}Object.values(v).forEach(closed);})(schema);
});

test('R4c-2 registry purposes expected fields states and limits agree between runtime and schema',()=>{
  assert.deepEqual(schema['x-purposes'],CONFIG_PURPOSES);assert.deepEqual(schema['x-expected-fields'],CONFIG_EXPECTED_FIELDS);
  assert.deepEqual(schema['x-limits'],JSON.parse(JSON.stringify(CONFIG_LIMITS)));assert.deepEqual(schema['x-profiles'],JSON.parse(JSON.stringify(CONFIG_PROFILES)));
  assert.deepEqual(CONFIG_PROFILES.map(p=>[p.config_profile_id,p.keys.map(k=>[k.key,...k.values]),p.restart_required,p.registered]),[['support-poll',[['poll_interval_seconds',30,60]],false,false]]);
  assert.deepEqual(schema['x-error-codes'],CONFIG_ERROR_CODES);assert.deepEqual(schema['x-report-states'],CONFIG_REPORT_STATES);assert.deepEqual(new Set(schema['x-states']),new Set(CONFIG_STATES));
  assert.deepEqual([CONFIG_LIMITS.preview_ttl_ms,CONFIG_LIMITS.grant_ttl_ms,CONFIG_LIMITS.effect_max_ms],[300000,30000,1800000]);
  for(const p of ['operation','restart-operation','transfer-request'])assert.ok(!CONFIG_PURPOSES.includes(p));
});

test('R4c-2 effect deadline is fixed before the intent hash and cannot grow in approval or any signed purpose',async()=>{
  assert.equal(approval.intent_hash,await hashConfigIntent(intent));assert.equal(approval.approval_hash,await hashConfigApproval(approval));
  await assert.rejects(validateConfigApproval(approval,{now:NOW,intent:{...intent,effect_expires_at:intent.effect_expires_at-1}}));
  await assert.rejects(validateConfigApproval({...approval,expires_at:intent.effect_expires_at+1},{now:NOW,intent}));
  for(const name of ['Consent preview','Operation','Grant']) {
    const e=fixture.positive.find(v=>v.name===name),tooLong={...e.value,effect_expires_at:e.value.issued_at+1800001};if(e.purpose==='config-operation')tooLong.payload_hash=await hashConfigPayload(tooLong);
    await assert.rejects(validateConfigTypedPayload(e.purpose,tooLong,{now:NOW}),name);
    const shorter={...e.value,effect_expires_at:e.value.expires_at-1};if(e.purpose==='config-operation')shorter.payload_hash=await hashConfigPayload(shorter);
    await assert.rejects(validateConfigTypedPayload(e.purpose,shorter,{now:NOW}),name);
    await assert.rejects(validateConfigTypedPayload(e.purpose,e.value,{now:e.value.expires_at}),name);
  }
  assert.throws(()=>validateConfigIntent({...intent,effect_expires_at:intent.issued_at+59999},{now:NOW}));
});

test('R4c-2 historical mode waives expiry only and never accepts future not_before or nonboolean options',async()=>{
  for(const name of ['Consent preview','Operation','Grant']) {
    const e=fixture.positive.find(v=>v.name===name),v=clone(e.value);v.not_before=NOW+1;if(e.purpose==='config-operation')v.payload_hash=await hashConfigPayload(v);
    await assert.rejects(validateConfigTypedPayload(e.purpose,v,{now:NOW,allowExpired:true}),name);
    for(const option of [1,'true',null,{}])await assert.rejects(validateConfigTypedPayload(e.purpose,e.value,{now:NOW,allowExpired:option}),name);
    await validateConfigTypedPayload(e.purpose,e.value,{now:e.value.expires_at,allowExpired:true});
  }
  await assert.rejects(validateConfigApproval(approval,{now:NOW,intent,allowExpired:1}));
});

test('R4c-2 flat preview must match retained intent and individual approval rather than self-authored hashes',async()=>{
  await validateConfigConsentPreview(preview,{now:NOW,intent,approval});
  const changed={...preview,changes:[{key:'poll_interval_seconds',from:30,to:60}]};await assert.rejects(validateConfigConsentPreview(changed,{now:NOW,intent,approval}));
  await assert.rejects(validateConfigConsentPreview({...preview,approved_by:'1'.repeat(64)},{now:NOW,intent,approval}));
  await assert.rejects(validateConfigConsentPreview(preview,{now:NOW,intent:{...intent,excerpt_sha256:'2'.repeat(64)},approval}));
});

test('R4c-2 preview confirmation cannot begin before its retained individual approval is valid',async()=>{
  const a=clone(approval);a.not_before=NOW+1000;a.approval_hash=await hashConfigApproval(a);
  const p={...preview,approval_hash:a.approval_hash};
  await assert.rejects(validateConfigConsentPreview(p,{now:NOW+2000,intent,approval:a}));
  await validateConfigConsentPreview({...p,not_before:a.not_before},{now:NOW+2000,intent,approval:a});
});

test('R4c-2 local receipt confirmation and immutable ACK have distinct deadline and receipt identities',async()=>{
  assert.equal(receipt.preview_payload_hash,await hashConfigPreview(preview));assert.equal(acceptance.local_change_receipt_hash,await hashConfigLocalChangeReceipt(receipt));
  await validateConfigLocalChangeReceipt(receipt,receiptOptions);await validateConfigAcceptance(acceptance,ackOptions);
  await assert.rejects(validateConfigLocalChangeReceipt({...receipt,confirmed_at:preview.not_before-1},receiptOptions));
  await assert.rejects(validateConfigLocalChangeReceipt({...receipt,confirmed_at:preview.expires_at},receiptOptions));
  await assert.rejects(validateConfigLocalChangeReceipt({...receipt,expires_at:preview.expires_at+1},receiptOptions));
  await assert.rejects(validateConfigAcceptance({...acceptance,accepted_at:receipt.expires_at},ackOptions));
  await assert.rejects(validateConfigAcceptance({...acceptance,expires_at:acceptance.expires_at+1},ackOptions));
  assert.equal(await hashConfigAcceptance(acceptance),await hashConfigAcceptance(clone(acceptance)));
});

test('R4c-2 exact retained receipt and ACK may support an operation after preview expiry without renewing authority',async()=>{
  const c=value('Authorization chain'),later=preview.expires_at+1000;c.operation.issued_at=later;c.operation.not_before=later;c.operation.payload_hash=await hashConfigPayload(c.operation);
  c.admission.admitted_at=later;c.admission.payload_hash=c.operation.payload_hash;c.grant.issued_at=later;c.grant.not_before=later;c.grant.expires_at=later+30000;c.grant.payload_hash=c.operation.payload_hash;
  await validateConfigAuthorizationChain(c,{now:later});
  await assert.rejects(validateConfigAuthorizationChain({...c,acceptance:{...c.acceptance,accepted_at:receipt.expires_at}},{now:later}));
  await assert.rejects(validateConfigAuthorizationChain(c,{now:c.grant.expires_at}));
  await validateConfigAuthorizationChain(c,{now:c.operation.expires_at+1,allowExpired:true});
});

test('R4c-2 authorization chain binds scope changes immutable deadlines IDs hashes and admission owner',async()=>{
  const original=value('Authorization chain');await validateConfigAuthorizationChain(original,{now:NOW});
  for(const [record,key,changed] of [['receipt','key_id','00000000-0000-4000-8000-000000000099'],['acceptance','local_change_receipt_hash','1'.repeat(64)],['operation','local_change_receipt_id','00000000-0000-4000-8000-000000000099'],['grant','owner_generation','1'.repeat(32)],['admission','current_revision',8]]) {
    const c=clone(original);c[record][key]=changed;
    if(record==='operation')c.operation.payload_hash=await hashConfigPayload(c.operation);
    await assert.rejects(validateConfigAuthorizationChain(c,{now:NOW}),record+'.'+key);
  }
  const short=clone(original);short.operation.expires_at=NOW+1000;short.operation.payload_hash=await hashConfigPayload(short.operation);short.admission.payload_hash=short.operation.payload_hash;short.admission.expires_at=short.operation.expires_at;short.grant.payload_hash=short.operation.payload_hash;short.grant.expires_at=NOW+2000;
  await assert.rejects(validateConfigAuthorizationChain(short,{now:NOW}));
});

test('R4c-2 asynchronous chain validation snapshots every caller record before its first hash await',async()=>{
  const c=value('Authorization chain'),before=canonical(c),pending=validateConfigAuthorizationChain(c,{now:NOW});
  c.intent.changes[0].to=60;c.receipt.device_id='00000000-0000-4000-8000-000000000099';c.grant.owner_generation='1'.repeat(32);
  assert.equal(canonical(await pending),before);
});

test('R4c-2 application and verification use original grant/admission and exact to witness with a new generation',async()=>{
  await validateConfigOutcome(value('Applying report'),outcomeOptions);await validateConfigOutcome(value('Applied report'),outcomeOptions);await validateConfigOutcome(value('Verified report'),outcomeOptions);
  const noWitness=value('Applied report');noWitness.witness=null;await validateConfigOutcome(noWitness,outcomeOptions);
  for(const changed of [{witness:null},{witness:{...value('Verified report').witness,observed_value:60}},{revision:7,apply:{...value('Verified report').apply,applied_revision:7},witness:{...value('Verified report').witness,revision:7}},{grant_hash:'1'.repeat(64)},{admission_hash:'1'.repeat(64)},{owner_generation:'1'.repeat(32)},{started_at:grant.expires_at}])await assert.rejects(validateConfigOutcome({...value('Verified report'),...changed},outcomeOptions));
});

test('R4c-2 self-contained restoration may arrive first and must prove fresh generation and the original from witness',async()=>{
  const r=value('Restored report');await validateConfigOutcome(r,outcomeOptions);
  assert.equal(r.admission_hash,await hashConfigAdmission(admission));assert.equal(r.grant_hash,await hashConfigGrant(grant));
  for(const changed of [{apply:null},{witness:{...r.witness,observed_value:30}},{revision:7,restore:{...r.restore,restored_revision:7},witness:{...r.witness,revision:7}},{terminal_receipt:null},{terminal_receipt:{...r.terminal_receipt,kind:'apply_failed_prewrite'}}])await assert.rejects(validateConfigOutcome({...r,...changed},outcomeOptions));
  const lateNow=operation.effect_expires_at+600000;await validateConfigOutcome(r,{...outcomeOptions,now:lateNow});
});

test('R4c-2 definite no-write failure and restoration conflict require durable terminal writer records',async()=>{
  const failure=value('Definite prewrite failure'),conflict=value('Conflict with terminal writer');await validateConfigOutcome(failure,outcomeOptions);await validateConfigOutcome(conflict,outcomeOptions);
  for(const r of [failure,conflict])await assert.rejects(validateConfigOutcome({...r,terminal_receipt:null},outcomeOptions));
  await assert.rejects(validateConfigOutcome({...failure,error_code:'SYNTHETIC_EXCEPTION_TEXT'},outcomeOptions));
  await assert.rejects(validateConfigOutcome({...conflict,revision:conflict.apply.applied_revision},outcomeOptions));
  await assert.rejects(validateConfigOutcome({...conflict,revision:conflict.apply.applied_revision-1},outcomeOptions));
  assert.equal(configSlotHeld('failed',{terminalReceipt:failure.terminal_receipt}),false);assert.equal(configSlotHeld('restore_conflict',{terminalReceipt:conflict.terminal_receipt}),false);
  assert.equal(configSlotHeld('restored',{terminalReceipt:value('Restored report').terminal_receipt}),false);
});

test('R4c-2 late history is valid independently but cannot regress a retained terminal outcome',async()=>{
  const restored=value('Restored report'),applied=value('Applied report');await validateConfigOutcome(applied,outcomeOptions);
  await assert.rejects(validateConfigOutcome(applied,{...outcomeOptions,previous:restored}));
  await validateConfigOutcome(restored,{...outcomeOptions,previous:restored});
  const changed=clone(restored);changed.report_id='00000000-0000-4000-8000-000000000099';await assert.rejects(validateConfigOutcome(changed,{...outcomeOptions,previous:restored}));
});

test('R4c-2 unknown cannot advance back to applying and restore_unknown cannot advance to restore_pending',async()=>{
  const unknown=value('Unknown report'),applying=value('Applying report');applying.sequence=unknown.sequence+1;await validateConfigOutcome(applying,outcomeOptions);
  await assert.rejects(validateConfigOutcome(applying,{...outcomeOptions,previous:unknown}));
  await validateConfigOutcome(value('Verified report'),{...outcomeOptions,previous:unknown});
  const prior=value('Restore unknown report'),pending=value('Restore pending report');pending.sequence=prior.sequence+1;await validateConfigOutcome(pending,outcomeOptions);
  await assert.rejects(validateConfigOutcome(pending,{...outcomeOptions,previous:prior}));
});

test('R4c-2 asynchronous outcome validation snapshots original records and refuses changing causal apply facts',async()=>{
  const o=clone(operation),g=clone(grant),n=clone(admission),r=value('Restored report'),before=canonical(r),pending=validateConfigOutcome(r,{now:NOW,operation:o,grant:g,admission:n});
  o.changes[0].from=30;g.receipt_id='00000000-0000-4000-8000-000000000099';n.owner_generation='1'.repeat(32);r.apply.applied_revision=99;
  assert.equal(canonical(await pending),before);
  const moved=value('Verified report');moved.apply.applied_at++;await assert.rejects(validateConfigOutcome(moved,{...outcomeOptions,previous:value('Applied report')}));
  await assert.rejects(validateConfigOutcome({...value('Verified report'),started_at:NOW+200},{...outcomeOptions,previous:value('Applied report')}));
});

test('R4c-2 closed input registry and slot rules never treat value presence booleans expiry or receipt ACK as effect cleanup',()=>{
  assert.throws(()=>validateConfigChanges('support-poll',[{key:'poll_interval_seconds',from:60,to:30}],{from:30}));assert.throws(()=>validateConfigChanges('slack',[{key:'poll_interval_seconds',from:60,to:30}]));
  assert.throws(()=>validateConfigWitness({config_profile_id:'support-poll',key:'poll_interval_seconds',observed_value:30,revision:8,observed_at:NOW+300001,source:'running_process'},{now:NOW}));
  for(const state of ['grant_consumed','applying','applied','verified','unknown','restore_pending','restore_unknown','proposed','failed','restored','restore_conflict'])assert.equal(configSlotHeld(state),true,state);
  assert.equal(configSlotHeld('restore_conflict',{writerTerminal:true}),true);assert.equal(configSlotHeld('failed',{writerTerminal:true}),true);
  for(const state of ['expired','canceled'])assert.equal(configSlotHeld(state),false,state);
  for(const kind of ['preview','accept','poll','admit','grant','status'])assert.throws(()=>validateConfigControl(kind,{schema_version:`sdc.support.config-${kind}.v1`,extra:'synthetic'}),kind);
  assert.throws(()=>validateConfigIntent(JSON.stringify({...intent,path:'SYNTHETIC_FORBIDDEN'}),{now:NOW}));
});
