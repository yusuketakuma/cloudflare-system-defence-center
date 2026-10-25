import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import * as W from '../fleet/releases/apply-wire.js';
import { signApplyPayload, verifyApplyEnvelope } from '../fleet/releases/apply-signatures.js';
import { verifyRestartEnvelope } from '../fleet/support/restart-signatures.js';
import { canonical } from '../fleet/support/contracts.js';

// Synthetic R5b release-apply contract. Vectors are built from the R5a positive records; no owner, device or journal is exercised.
const read=p=>JSON.parse(readFileSync(new URL('../contracts/releases/'+p,import.meta.url),'utf8'));
const X=read('apply-vectors.json'),schema=read('apply.schema.json'),api=read('apply-api.schema.json'),release=read('release.schema.json'),rv=read('release-vectors.json');
const NOW=X.now,clone=v=>structuredClone(v),object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v),equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const pos=n=>clone(rv.positive.find(v=>v.name===n).value),trust=pos('Trust root version 1'),attestation=pos('Attestation'),plan=pos('Plan');
const files={'':schema,'apply.schema.json':schema,'apply-api.schema.json':api,'release.schema.json':release};
// Closed keyword subset shared with the other contract tests (local and sibling-file $ref). Shape only.
function matches(d,v,doc=schema) {
  if(d.$ref){const [file,path]=d.$ref.split('#');const target=file?files[file]:doc;return matches(target.$defs[path.split('/').at(-1)],v,target);}
  if(d.allOf&&!d.allOf.every(e=>matches(e,v,doc)))return false;
  if('const'in d&&!equal(v,d.const))return false;if(d.enum&&!d.enum.some(e=>equal(v,e)))return false;
  if(d.oneOf&&d.oneOf.filter(e=>matches(e,v,doc)).length!==1)return false;
  if(d.type){const ok={object:object(v),array:Array.isArray(v),string:typeof v==='string',integer:Number.isInteger(v),boolean:typeof v==='boolean',null:v===null}[d.type];if(!ok)return false;}
  if(typeof v==='number'&&(d.minimum!==undefined&&v<d.minimum||d.maximum!==undefined&&v>d.maximum))return false;
  if(typeof v==='string'&&(d.pattern&&!new RegExp(d.pattern).test(v)||d.maxLength!==undefined&&v.length>d.maxLength))return false;
  if(Array.isArray(v)&&(d.maxItems!==undefined&&v.length>d.maxItems||d.items&&!v.every(x=>matches(d.items,x,doc))))return false;
  if(object(v)){if(d.required?.some(k=>!Object.hasOwn(v,k)))return false;if(d.additionalProperties===false&&Object.keys(v).some(k=>!Object.hasOwn(d.properties??{},k)))return false;
    if(Object.entries(d.properties??{}).some(([k,e])=>Object.hasOwn(v,k)&&!matches(e,v[k],doc)))return false;}
  return true;
}
const valid=(name,v,doc=schema)=>matches(doc.$defs[name],v,doc);
const cjson=v=>Array.isArray(v)?'['+v.map(cjson).join(',')+']':object(v)?'{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+cjson(v[k])).join(',')+'}':JSON.stringify(v);
const sha=v=>createHash('sha256').update(typeof v==='string'?v:cjson(v),'utf8').digest('hex');
const without=(v,k)=>{const c=clone(v);delete c[k];return c;};
const status=(fn,s,code)=>assert.throws(fn,e=>e.status===s&&(!code||e.code===code));
const rejects=(p,s,code)=>assert.rejects(p,e=>e.status===s&&(!code||e.code===code));
const O={now:NOW+6000};
const records={intent:W.validateApplyIntent,approval:W.validateApplyApproval,preview:W.validateApplyPreview,operation:W.validateApplyOperation,localReceipt:W.validateApplyLocalReceipt,
  acceptance:W.validateApplyAcceptance,admission:W.validateApplyAdmission,grant:W.validateApplyGrant,result:W.validateApplyResult};
const names={intent:'Intent',approval:'Approval',preview:'Preview',operation:'Operation',localReceipt:'LocalReceipt',acceptance:'Acceptance',admission:'Admission',grant:'Grant',result:'Result'};
const chain=(over={})=>W.validateApplyAuthorization({operation:X.operation,approval:X.approval,preview:X.preview,localReceipt:X.localReceipt,acceptance:X.acceptance,registration:X.registration,expected:X.expected,grant:X.grant,admission:X.admission,now:NOW+6000,...over});
const witness=over=>W.validateApplyGrantWitness({plan,attestation,trust,preconditions:X.preconditions,state:X.controls.plan_report.state,now:NOW+6000,...over});

test('R5b closed constants, versions and every schema object are closed and match the wire module',()=>{
  assert.deepEqual(W.APPLY_PURPOSES,['release-apply-consent-preview','release-apply-operation','release-apply-execution-grant']);
  assert.equal(W.APPLY_EXPECTED_FIELDS.length,23);assert.deepEqual(W.APPLY_CONTROL_KINDS,['plan_report','preview','accept','poll','admit','grant','report','status']);
  assert.deepEqual(W.APPLY_ADMIN_KINDS,['propose','approve','revoke','read']);
  for(const [k,n] of Object.entries(names))assert.equal(schema.$defs[n].properties.schema_version.const,X[k].schema_version,k);
  assert.deepEqual(schema.$defs.Result.properties.error_code.enum,[...W.APPLY_ERROR_CODES]);assert.equal(schema.$defs.Intent.properties.tenant.const,'self');
  assert.equal(schema.$defs.Intent.properties.canary_stage.const,'self_test');
  (function closed(v){if(!v||typeof v!=='object')return;if(v.type==='object'){assert.equal(v.additionalProperties,false);assert.deepEqual([...v.required].sort(),Object.keys(v.properties).sort());}Object.values(v).forEach(closed);})({schema,api});
  for(const purpose of W.APPLY_PURPOSES)assert.ok(!['restart-operation','restart-execution-grant','restart-consent-preview','release-root','release-attestation'].includes(purpose));
});

test('R5b positive vectors pass the closed schema and the semantic validators, controls and admin requests included',()=>{
  for(const [k,validate] of Object.entries(records)){assert.equal(valid(names[k],X[k]),true,k);assert.equal(canonical(validate(X[k],k==='result'?{now:NOW+20000}:O)),canonical(X[k]),k);}
  for(const [kind,v] of Object.entries(X.controls)){assert.equal(valid('Control_'+kind,v),true,kind);assert.equal(canonical(W.validateApplyControl(kind,v,{now:NOW+20000})),canonical(v),kind);}
  for(const [kind,v] of Object.entries(X.admin)){assert.equal(valid('Admin_'+kind,v),true,kind);assert.equal(canonical(W.validateApplyAdmin(kind,v)),canonical(v));}
  assert.equal(valid('Policy',X.policy),true);assert.equal(canonical(W.validateApplyPolicy(X.policy)),canonical(X.policy));
  assert.equal(valid('AcceptRequest',{control:X.controls.accept,receipt:X.localReceipt},api),true);
});

test('R5b hash DAG matches an independent CJSON SHA-256 and binds plan, report and change consent',async()=>{
  assert.equal(X.intent.plan_hash,await (await import('../fleet/releases/contracts.js')).hashReleasePlan(plan));
  assert.equal(X.intent.plan_report_hash,sha(X.controls.plan_report));
  assert.equal(await W.hashApplyIntent(X.intent),sha(X.intent));assert.equal(X.approval.intent_hash,sha(X.intent));
  assert.equal(X.approval.approval_hash,sha(without(X.approval,'approval_hash')));
  assert.equal(X.preview.change_binding_hash,sha({schema_version:'sdc.release.apply-change-binding.v1',intent_hash:X.intent.intent_hash??sha(X.intent),approval_hash:X.approval.approval_hash,change_consent_id:X.preview.change_consent_id,claim_id:X.intent.claim_id,key_id:X.intent.key_id}));
  assert.equal(X.operation.preview_payload_hash,sha(X.preview));assert.equal(X.localReceipt.receipt_hash,sha(without(X.localReceipt,'receipt_hash')));
  assert.equal(X.operation.payload_hash,sha(without(X.operation,'payload_hash')));
  for(const p of W.APPLY_PURPOSES.slice(0,2))await W.validateApplyTypedPayload(p,p.endsWith('preview')?X.preview:X.operation,O);
  const moved={...clone(X.operation),target_code_seq:43};await rejects(W.validateApplyTypedPayload('release-apply-operation',moved,O),409);
});

test('R5b rejects missing, unknown and private fields, ambiguous JSON, customer tenants and anything outside the v1 self-test scope',()=>{
  for(const [k,validate] of Object.entries(records)) {
    const o=k==='result'?{now:NOW+20000}:O;
    for(const key of Object.keys(X[k]))status(()=>validate(without(X[k],key),o),400);
    for(const key of ['patient_id','secret','url','argv','shell','path'])status(()=>validate({...X[k],[key]:'synthetic-refused'},o),400);
  }
  const text=JSON.stringify(X.intent);
  for(const raw of ['﻿'+text,text.replace('{','{"type":"release.apply",'),new Uint8Array([0xff])])status(()=>W.validateApplyIntent(raw,O),400);
  for(const [key,value] of [['tenant','customer-a'],['canary_stage','consented_single'],['canary_stage','customer_batch'],['type','release.rollback'],['completion_timeout_ms',900000],['purpose_code','FREE_TEXT'],['product','other']])
    status(()=>W.validateApplyIntent({...X.intent,[key]:value},O),400);
  status(()=>W.validateApplyIntent({...X.intent,expires_at:X.intent.window.ends_at+1},O),400);
  status(()=>W.validateApplyIntent(X.intent,{now:X.intent.expires_at}),409,'RELEASE_APPLY_EXPIRED');
});

test('R5b external policy: self-tenant registrations only, owner required, no duplicates, at most 16, 16 KiB',()=>{
  const p=clone(X.policy),reg=p.device_registrations[0];
  status(()=>W.validateApplyPolicy({...p,device_registrations:[{...reg,tenant:'customer-a'}]}),400);
  status(()=>W.validateApplyPolicy({...p,owners:[]}),400);
  status(()=>W.validateApplyPolicy({...p,device_registrations:[reg,{...reg,registration_id:'00000000-0000-4000-8000-000000000099'}]}),400);
  status(()=>W.validateApplyPolicy({...p,device_registrations:[{...reg,owner_revision:2}]}),400);
  status(()=>W.validateApplyPolicy({...p,device_registrations:[{...reg,verified_result_supported:'yes'}]}),400);
  const many=Array.from({length:17},(_,i)=>({...reg,registration_id:`00000000-0000-4000-8000-${String(100+i).padStart(12,'0')}`,device_id:`00000000-0000-4000-8000-${String(200+i).padStart(12,'0')}`}));
  status(()=>W.validateApplyPolicy({...p,device_registrations:many}),400);
  assert.equal(W.validateApplyPolicy({...p,device_registrations:many.slice(0,16)}).device_registrations.length,16);
  assert.equal(W.validateApplyPolicy({...p,owners:[],device_registrations:[]}).owners.length,0);
});

test('R5b authorization chain binds intent, approval, preview, receipt, ACK, admission and grant exactly',async()=>{
  const ok=await chain();assert.equal(ok.grant.grant_id,X.grant.grant_id);
  await rejects(chain({approval:{...clone(X.approval),approved_by:'f'.repeat(64)}}),409);
  await rejects(chain({localReceipt:{...clone(X.localReceipt),confirmed_at:X.preview.not_before-1}}),409);
  await rejects(chain({acceptance:{...clone(X.acceptance),local_change_receipt_hash:'f'.repeat(64)}}),409);
  await rejects(chain({expected:{...clone(X.expected),plan_hash:'f'.repeat(64)}}),409);
  await rejects(chain({expected:{...clone(X.expected),trust_digest:'f'.repeat(64)}}),409);
  await rejects(chain({registration:{...clone(X.registration),key_id:'00000000-0000-4000-8000-000000000098'}}),409);
  await rejects(chain({registration:{...clone(X.registration),expires_at:NOW+6000}}),409);
  await rejects(chain({admission:{...clone(X.admission),owner_generation:'1'.repeat(32)}}),409);
  await rejects(chain({admission:{...clone(X.admission),admitted_at:X.acceptance.accepted_at-1}}),409);
  await rejects(chain({grant:{...clone(X.grant),operation_id:'00000000-0000-4000-8000-000000000097'}}),409);
  status(()=>W.validateApplyGrant({...X.grant,expires_at:X.grant.issued_at+30001},O),400);
});

test('R5b grant witness: fresh preconditions and State must match the plan, else RELEASE_PLAN_STALE',async()=>{
  const ok=await witness();assert.deepEqual([ok.preflight_sha256,ok.state_sha256],[X.grant.preflight_sha256,X.grant.state_sha256]);
  const p=X.preconditions,s=X.controls.plan_report.state,stale=over=>rejects(witness(over),409,'RELEASE_PLAN_STALE');
  await stale({preconditions:{...clone(p),hand_edited:true}});
  await stale({preconditions:{...clone(p),current_commit:'1'.repeat(40)}});
  await stale({preconditions:{...clone(p),observed_at:NOW+6000-300001}});
  await stale({preconditions:{...clone(p),observed_at:NOW+6000+1001}});
  await stale({preconditions:{...clone(p),free_bytes:0}});
  await stale({state:{...clone(s),highest_seen:{code_seq:43,release_id:'5'.repeat(64)}}});
  await stale({state:{...clone(s),installed:{code_seq:41,release_id:'4'.repeat(64)}}});
  await stale({state:{...clone(s),unresolved:{operation_id:'00000000-0000-4000-8000-000000000096',plan_sha256:'1'.repeat(64),phase:'unknown'}}});
  await stale({state:{...clone(s),trust_digest:'f'.repeat(64)}});
  // A larger free_bytes is a fresh observation, not a plan change.
  assert.ok((await witness({preconditions:{...clone(p),free_bytes:p.free_bytes*2}})).preflight_sha256);
});

test('R5b signatures verify only with the dedicated pin, purpose and independent expected bindings',async()=>{
  const v=(env,purpose,o={})=>verifyApplyEnvelope(env,{purpose,keys:X.pins,now:NOW+6000,expected:X.expected,...o});
  assert.equal(canonical(await v(X.envelopes.preview,'release-apply-consent-preview',{now:NOW+3000})),canonical(X.preview));
  assert.equal(canonical(await v(X.envelopes.operation,'release-apply-operation')),canonical(X.operation));
  assert.equal(canonical(await v(X.envelopes.grant,'release-apply-execution-grant')),canonical(X.grant));
  await rejects(v(X.envelopes.operation,'release-apply-execution-grant'),401);
  await rejects(v(X.envelopes.operation,'release-apply-operation',{expected:{...clone(X.expected),device_id:'00000000-0000-4000-8000-000000000095'}}),401,'SUPPORT_SIGNATURE_SCOPE_DENIED');
  await rejects(v(X.envelopes.operation,'release-apply-operation',{expected:without(X.expected,'plan_hash')}),401,'SUPPORT_SIGNATURE_SCOPE_DENIED');
  await rejects(v({...X.envelopes.operation,signature:X.envelopes.grant.signature},'release-apply-operation'),401);
  await rejects(v(X.envelopes.operation,'release-apply-operation',{keys:[{...X.pins[0],purposes:['release-apply-execution-grant']}]}),401,'SUPPORT_SIGNATURE_KEY_DENIED');
  // A restart verifier never accepts the new family, even with the same key material.
  await rejects(verifyRestartEnvelope(X.envelopes.grant,{purpose:'restart-execution-grant',keys:X.pins.map(k=>({...k,purposes:['restart-execution-grant']})),now:NOW+6000,expected:X.expected}),401);
  const pair=await crypto.subtle.generateKey({name:'RSA-PSS',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
  const b64=b=>Buffer.from(b).toString('base64url'),keys=[{...X.pins[0],kid:'synthetic-test',spki:b64(await crypto.subtle.exportKey('spki',pair.publicKey))}];
  const signed=await signApplyPayload(X.grant,{purpose:'release-apply-execution-grant',kid:'synthetic-test',privateKey:b64(await crypto.subtle.exportKey('pkcs8',pair.privateKey)),keys,now:NOW+6000});
  assert.equal(canonical(await v(signed,'release-apply-execution-grant',{keys})),canonical(X.grant));
  await rejects(signApplyPayload({...clone(X.grant),tenant:'customer-a'},{purpose:'release-apply-execution-grant',kid:'synthetic-test',privateKey:'AA',keys,now:NOW+6000}),401);
});

test('R5b result and report shapes: the success form needs every fact; a pre-start failure carries no start evidence',()=>{
  const r=X.result,now={now:NOW+20000};
  for(const key of ['start_receipt_id','verified_at','installed_release_id'])status(()=>W.validateApplyResult({...r,[key]:null},now),400);
  status(()=>W.validateApplyResult({...r,installed_release_id:'9'.repeat(64)},now),400);
  status(()=>W.validateApplyResult({...r,started_at:null},now),400);
  const pre={...clone(r),error_code:'PRECHECK_FAILED',readiness:'unknown',start_receipt_id:null,started_at:null,installed_release_id:null,installed_code_seq:null,verified_at:null};
  assert.equal(W.validateApplyResult(pre,now).error_code,'PRECHECK_FAILED');status(()=>W.validateApplyResult({...pre,start_receipt_id:r.start_receipt_id,started_at:r.started_at},now),400);
  const report=X.controls.report;
  status(()=>W.validateApplyControl('report',{...report,result:pre},now),400);
  status(()=>W.validateApplyControl('report',{...report,state:'running',result:r},now),400);
  status(()=>W.validateApplyControl('report',{...report,result:{...r,grant_id:'00000000-0000-4000-8000-000000000094'}},now),409);
  assert.equal(W.validateApplyControl('report',{...report,state:'failed',result:{...pre,generated_at:report.observed_at}},now).state,'failed');
  assert.equal(W.validateApplyControl('report',{...report,state:'unknown',result:null},now).result,null);
});

test('R5b outcome binding ties a report to the stored operation, grant and admission and the grant window',async()=>{
  const o={operation:X.operation,grant:X.grant,admission:X.admission,now:NOW+20000};
  assert.equal((await W.validateApplyOutcome(X.controls.report,o)).sequence,2);
  await rejects(W.validateApplyOutcome({...clone(X.controls.report),grant_id:'00000000-0000-4000-8000-000000000093',result:{...clone(X.result),grant_id:'00000000-0000-4000-8000-000000000093'}},o),409);
  await rejects(W.validateApplyOutcome({...clone(X.controls.report),result:{...clone(X.result),started_at:X.grant.not_before-1}},o),409);
  await rejects(W.validateApplyOutcome(X.controls.report,{...o,admission:{...clone(X.admission),receipt_id:'00000000-0000-4000-8000-000000000092'}}),409);
  // The admission must itself name this operation and payload and precede the grant (R5BC-1).
  await rejects(W.validateApplyOutcome(X.controls.report,{...o,admission:{...clone(X.admission),operation_id:'00000000-0000-4000-8000-000000000091'}}),409);
  await rejects(W.validateApplyOutcome(X.controls.report,{...o,admission:{...clone(X.admission),payload_hash:'f'.repeat(64)}}),409);
  await rejects(W.validateApplyOutcome(X.controls.report,{...o,admission:{...clone(X.admission),admitted_at:X.grant.issued_at+1}}),409);
});

test('R5b report decision: facts, capability normalization, forward/duplicate/history and slot release (C1)',()=>{
  const H=c=>c.repeat(64),r=X.controls.report,pre={...clone(X.result),error_code:'PRECHECK_FAILED',readiness:'unknown',start_receipt_id:null,started_at:null,installed_release_id:null,installed_code_seq:null,verified_at:null};
  const decide=(report,stored={},supported=false,hash=H('1'))=>W.decideApplyReport({report,reportHash:hash,stored,verifiedResultSupported:supported});
  const held=fn=>assert.throws(fn,e=>e.status===409&&e.hold===true);
  // First report is a complete success form: unknown without the capability, succeeded with it (only then the slot is released).
  assert.deepEqual([decide(r).adopted,decide(r).releaseSlot],['unknown',false]);assert.deepEqual([decide(r,{},true).adopted,decide(r,{},true).releaseSlot],['succeeded',true]);
  // Re-reporting the unsupported success form is unknown -> unknown with a higher sequence.
  const latestUnknown={latest:{sequence:2,hash:H('1'),adopted:'unknown'},facts:decide(r).facts};
  assert.equal(decide({...r,sequence:3},latestUnknown,false,H('2')).disposition,'advanced');
  // Duplicate and conflicting same-sequence reports; lower sequences are history, not a regression.
  assert.equal(decide(r,latestUnknown,false,H('1')).disposition,'duplicate');held(()=>decide(r,latestUnknown,false,H('3')));
  assert.equal(decide({...r,sequence:1,state:'running',result:null},latestUnknown,false,H('4')).disposition,'history');
  // Unknown, then start evidence arrives for the first time: accepted; a changed known fact is a hold.
  const blank={latest:{sequence:1,hash:H('5'),adopted:'unknown'},facts:{}};
  assert.equal(decide({...r,sequence:2,state:'unknown',result:{...clone(X.result),error_code:'RESULT_UNKNOWN',readiness:'unknown',installed_release_id:null,installed_code_seq:null,verified_at:null}},blank).facts.started_at,X.result.started_at);
  held(()=>decide({...r,sequence:3},{latest:{sequence:2,hash:H('6'),adopted:'unknown'},facts:{started_at:X.result.started_at-1}}));
  // A pre-start failure releases the slot only while no start was ever known; null never erases a known start.
  const fail={...r,sequence:2,state:'failed',result:{...pre,generated_at:r.observed_at}};
  assert.equal(decide(fail,{latest:{sequence:1,hash:H('7'),adopted:'running'},facts:{}}).releaseSlot,true);
  const afterStart=decide(fail,{latest:{sequence:1,hash:H('7'),adopted:'running'},facts:{start_receipt_id:X.result.start_receipt_id,started_at:X.result.started_at}});
  assert.deepEqual([afterStart.adopted,afterStart.releaseSlot,afterStart.facts.started_at],['failed',false,X.result.started_at]);
  // A slot freed as a definite pre-start failure is persisted terminal evidence: a start fact arriving later, in any
  // sequence, is a hold (R5BC-2); a later report without start facts stays plain history.
  const released=decide(fail,{facts:{}});assert.deepEqual([released.releaseSlot,released.releasedPrestart],[true,true]);
  const freed={latest:{sequence:2,hash:H('9'),adopted:'failed'},facts:released.facts,released_prestart:true};
  const lateStart={...r,sequence:1,state:'running',result:{...clone(X.result),error_code:'RESULT_UNKNOWN',readiness:'unknown',installed_release_id:null,installed_code_seq:null,verified_at:null}};
  held(()=>decide(lateStart,freed));held(()=>decide({...lateStart,sequence:3},freed));
  assert.equal(decide({...r,sequence:1,state:'running',result:null},freed).disposition,'history');
  assert.equal(decide(fail,freed,false,H('9')).disposition,'duplicate');
  assert.equal(afterStart.releasedPrestart,false);
  assert.throws(()=>decide(r,{released_prestart:'yes'}),e=>e.status===400);
  // Install evidence from an earlier report (no start fields) also rules out a pre-start failure: the slot stays held.
  const installedOnly={latest:{sequence:1,hash:H('a'),adopted:'unknown'},facts:{installed_release_id:X.result.release_id,installed_code_seq:X.result.target_code_seq}};
  const keep=decide(fail,installedOnly);assert.deepEqual([keep.adopted,keep.releaseSlot,keep.releasedPrestart],['failed',false,false]);
  // Terminal states do not move forward; running cannot follow unknown.
  held(()=>decide({...r,sequence:4},{latest:{sequence:3,hash:H('8'),adopted:'succeeded'},facts:{}},true));
  held(()=>decide({...r,sequence:4,state:'running',result:null},{latest:{sequence:3,hash:H('8'),adopted:'unknown'},facts:{}}));
});

test('R5b largest legal responses and requests fit the 16 KiB wrappers and still verify',async()=>{
  const M=X.max;assert.equal(M.error,undefined);assert.equal(M.limit,16384);
  for(const [route,bytes] of Object.entries(M.sizes))assert.ok(bytes<=16384,route+' '+bytes);
  assert.ok(M.sizes.preview>12000,'the fixture really is near the bound');
  const resp=(route,body)=>new TextEncoder().encode(canonical({schema_version:`sdc.release.apply-${route}-response.v1`,...body,request_id:'00000000-0000-4000-8000-000000009999'})).length;
  assert.equal(resp('preview',{intent:M.intent,approval:M.approval,preview:M.envelopes.preview}),M.sizes.preview);
  assert.equal(resp('poll',{context:{intent:M.intent,approval:M.approval,acceptance:M.acceptance,operation:M.envelopes.operation,admission:M.admission}}),M.sizes.poll);
  assert.equal(M.intent.audience.length,100);assert.equal(M.intent.realm_epoch.length,128);assert.equal(M.intent.policy_epoch,Number.MAX_SAFE_INTEGER);
  assert.equal(valid('PreviewResponse',{schema_version:'sdc.release.apply-preview-response.v1',intent:M.intent,approval:M.approval,preview:M.envelopes.preview,request_id:'00000000-0000-4000-8000-000000009999'},api),true);
  assert.equal(canonical(await verifyApplyEnvelope(M.envelopes.grant,{purpose:'release-apply-execution-grant',keys:X.pins,now:NOW+6000,expected:M.expected})),canonical(JSON.parse(Buffer.from(M.envelopes.grant.payload,'base64url').toString())));
  assert.ok(new TextEncoder().encode(canonical(M.grant_control)).length<=16384);
});
