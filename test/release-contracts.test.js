import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { canonical } from '../fleet/support/contracts.js';
import * as R from '../fleet/releases/contracts.js';

const schema=JSON.parse(readFileSync(new URL('../contracts/releases/release.schema.json',import.meta.url),'utf8'));
const vectors=JSON.parse(readFileSync(new URL('../contracts/releases/release-vectors.json',import.meta.url),'utf8'));
const NOW=vectors.now,clone=v=>JSON.parse(JSON.stringify(v));
const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v),equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
// Closed keyword subset shared with the other contract tests. Shape only.
function matches(d,v) {
  if(d.$ref)return matches(schema.$defs[d.$ref.split('/').at(-1)],v);
  if('const'in d&&!equal(v,d.const))return false;if(d.enum&&!d.enum.some(e=>equal(v,e)))return false;
  if(d.oneOf&&d.oneOf.filter(e=>matches(e,v)).length!==1)return false;
  if(d.type){const ok={object:object(v),array:Array.isArray(v),string:typeof v==='string',integer:Number.isInteger(v),boolean:typeof v==='boolean',null:v===null}[d.type];if(!ok)return false;}
  if(typeof v==='number'&&(d.minimum!==undefined&&v<d.minimum||d.maximum!==undefined&&v>d.maximum))return false;
  if(typeof v==='string'&&(d.pattern&&!new RegExp(d.pattern).test(v)||d.maxLength!==undefined&&v.length>d.maxLength))return false;
  if(Array.isArray(v)&&(d.minItems!==undefined&&v.length<d.minItems||d.maxItems!==undefined&&v.length>d.maxItems||d.items&&!v.every(x=>matches(d.items,x))))return false;
  if(object(v)){if(d.required?.some(k=>!Object.hasOwn(v,k)))return false;if(d.additionalProperties===false&&Object.keys(v).some(k=>!Object.hasOwn(d.properties??{},k)))return false;
    if(Object.entries(d.properties??{}).some(([k,e])=>Object.hasOwn(v,k)&&!matches(e,v[k])))return false;}
  return true;
}
const valid=(name,v)=>matches(schema.$defs[name],v);
const positive=name=>vectors.positive.find(v=>v.name===name).value;
const trust=positive('Trust root version 1'),attestation=positive('Attestation'),state=positive('State'),plan=positive('Plan');
// The same semantic validator for each definition, with the fixture context a caller would supply.
const validators={
  Trust:v=>R.validateReleaseTrust(v,{now:NOW}),
  Attestation:v=>R.validateReleaseAttestation(v,{now:NOW,trust}),
  State:v=>R.validateReleaseState(v),
  Plan:(v,context={})=>R.validateReleasePlan(v,{now:NOW,trust,attestation,state:context.state??state}),
};
const rejects=(promiseOrFn,status=400)=>assert.rejects(async()=>typeof promiseOrFn==='function'?promiseOrFn():promiseOrFn,e=>e.status===status&&(status===400?e.code==='RELEASE_INVALID_CONTRACT':e.code==='RELEASE_CONFLICT'));

test('R5a closed constants match the fixed API, schema enums and declared byte budgets',()=>{
  assert.deepEqual(R.RELEASE_PURPOSES,['release-root','release-attestation']);
  assert.deepEqual(R.RELEASE_EXPECTED_FIELDS,['product','trust_domain','environment','stream_id']);
  assert.deepEqual({...R.RELEASE_LIMITS},{payload_bytes:8192,envelope_bytes:16384,root_proof_bytes:98304,root_keys:3,root_threshold:2,release_keys:3,revoked_keys:16,retired_root_keys:16,root_steps:32,spki_bytes:2048,platforms:8,accepted_schemas:16,trust_ttl_ms:31536000000});
  assert.deepEqual(Object.values(R.RELEASE_PREFIXES),['SDC-RELEASE-TRUST-v1\n','SDC-RELEASE-CORE-v1\n','SDC-RELEASE-MANIFEST-v1\n','SDC-RELEASE-PLAN-v1\n','SDC-RELEASE-PRECONDITION-v1\n']);
  assert.equal(schema['x-payload-bytes'],R.RELEASE_LIMITS.payload_bytes);assert.equal(schema['x-envelope-bytes'],R.RELEASE_LIMITS.envelope_bytes);assert.equal(schema['x-root-proof-bytes'],R.RELEASE_LIMITS.root_proof_bytes);
  for(const [k,max] of Object.entries(R.RELEASE_POLICY_CEILINGS))assert.equal(schema.$defs.Policy.properties[k].maximum,max,k);
  assert.deepEqual(schema.$defs.Recovery.properties.reason.enum,R.RELEASE_RECOVERY_REASONS);assert.deepEqual(schema.$defs.Plan.properties.canary_stage.enum,R.RELEASE_CANARY_STAGES);
  assert.deepEqual(schema.$defs.Plan.properties.modes.items.enum,R.RELEASE_MODES);
  const art=schema.$defs.Core.properties.artifact.properties;assert.deepEqual({format:art.format.const,object_format:art.object_format.const},{...R.RELEASE_ARTIFACT});
  for(const [kind,version] of Object.entries(R.RELEASE_VERSIONS)){const d=schema.$defs[{core:'Core',attestation:'Attestation',trust:'Trust',recovery:'Recovery',state:'State',plan:'Plan'}[kind]];assert.equal(d.properties.schema_version.const,version,kind);}
  (function closed(v){if(!v||typeof v!=='object')return;if(v.type==='object'){assert.equal(v.additionalProperties,false);assert.deepEqual([...v.required].sort(),Object.keys(v.properties).sort());}Object.values(v).forEach(closed);})(schema);
});

test('R5a positive vectors pass both the closed schema and the semantic validators',async()=>{
  assert.equal(vectors.positive.length,8);
  for(const v of vectors.positive) {
    assert.equal(valid(v.definition,v.value),true,v.name);
    const result=v.definition==='Trust'?R.validateReleaseTrust(v.value,v.validate_without_now?{}:{now:NOW}):await validators[v.definition](v.value);
    assert.equal(canonical(result),canonical(v.value),v.name);
  }
});

test('R5a negative vectors are rejected by schema and validator together, or by the validator alone when semantic',async()=>{
  assert.equal(vectors.negative.length,36);
  assert.deepEqual([...new Set(vectors.negative.map(v=>v.t_id))].sort(),['T42','T43','T44','T45','T46']);
  // Fixture integrity: a negative fails for its own reason, never for a stale identity left over from editing the Core.
  for(const v of vectors.negative.filter(v=>v.definition==='Attestation'&&v.name!=='Attestation release id not the Core hash'))assert.equal(v.value.release_id,await R.hashReleaseCore(v.value.core),v.name);
  for(const v of vectors.negative) {
    assert.equal(valid(v.definition,v.value),v.layer==='semantic',`${v.name}: schema`);
    await rejects(()=>validators[v.definition](v.value,v),v.status);
  }
});

test('R5a identities are domain separated and a release is identified by its Core hash, never a tag',async()=>{
  assert.equal(attestation.release_id,await R.hashReleaseCore(attestation.core));
  const hashes=await Promise.all([R.hashReleaseTrust,R.hashReleaseCore,R.hashReleaseManifest,R.hashReleasePlan,R.hashReleasePreconditions].map(f=>f(attestation.core)));
  assert.equal(new Set(hashes).size,5);
  assert.equal(plan.manifest_digest,await R.hashReleaseManifest(attestation));assert.equal(plan.precondition_sha256,await R.hashReleasePreconditions(plan.preconditions));
  // A re-dated Attestation keeps the release_id but is a different manifest, so the plan no longer binds it.
  const redated={...clone(attestation),expires_at:attestation.expires_at-1};
  assert.equal((await R.validateReleaseAttestation(redated,{now:NOW,trust})).release_id,attestation.release_id);
  assert.notEqual(await R.hashReleaseManifest(redated),plan.manifest_digest);
  await rejects(()=>R.validateReleasePlan(plan,{now:NOW,trust,attestation:redated,state}));
});

test('R5a raw input rejects BOM, duplicate keys, floats, unsafe integers and oversize bytes; the largest legal Trust fits the payload budget',async()=>{
  const raw=JSON.stringify(trust);
  for(const bad of ['﻿'+raw,raw.replace('"root_version":1','"root_version":1,"root_version":1'),raw.replace('"root_version":1','"root_version":1.0'),raw.replace('"root_version":1','"root_version":9007199254740993')])assert.throws(()=>R.validateReleaseTrust(bad,{now:NOW}),e=>e.status===400);
  const largest=positive('Trust largest legal'),bytes=new TextEncoder().encode(canonical(largest)).length;
  assert.equal(bytes,vectors.max_legal_trust_bytes);assert.ok(bytes<=R.RELEASE_LIMITS.payload_bytes,String(bytes));
  assert.ok(R.validateReleaseTrust(JSON.stringify(largest)));
  assert.throws(()=>R.validateReleaseTrust(JSON.stringify(largest)+' '.repeat(R.RELEASE_LIMITS.payload_bytes-bytes+1)),e=>e.status===400);
  // Without any one policy value the Trust is rejected; no fallback ceiling is substituted.
  for(const k of Object.keys(R.RELEASE_POLICY_CEILINGS))assert.throws(()=>R.validateReleaseTrust({...clone(trust),policy:Object.fromEntries(Object.entries(trust.policy).filter(([key])=>key!==k))},{now:NOW}),e=>e.status===400,k);
  assert.throws(()=>R.validateReleaseTrust(trust,{now:trust.expires_at}),e=>e.status===400);assert.ok(R.validateReleaseTrust(trust,{now:trust.expires_at,allowExpired:true}));
});

test('R5a observation raises H before preflight, keeps bindings immutable and requires the existing binding explicitly',async()=>{
  for(const o of vectors.observations) {
    const options={now:NOW,trust,...(o.existing_binding==='absent'?{}:{existingBinding:o.existing_binding})},base={...clone(state),...(o.state_override??{})};
    if(o.expect.status!=='ok'){await rejects(()=>R.observeRelease(base,attestation,options),o.expect.status);continue;}
    const r=await R.observeRelease(base,attestation,options);
    assert.equal(canonical(r.state.highest_seen),canonical(o.expect.highest_seen),o.name);assert.equal(r.binding_new,o.expect.binding_new);assert.equal(r.highest_seen_raised,true);
    assert.equal(canonical(r.state.installed),canonical(state.installed));assert.equal(canonical(r.state.highest_installed),canonical(state.highest_installed));
  }
  // A known H/I/F point at the same sequence with another release id is a conflict, never an overwrite.
  const taken={...clone(state),highest_seen:{code_seq:42,release_id:'7'.repeat(64)}};
  await rejects(()=>R.observeRelease(taken,attestation,{now:NOW,trust,existingBinding:null}),409);
  // A lower authenticated sequence is recorded as a binding but never lowers H.
  const higher={...clone(state),highest_seen:{code_seq:50,release_id:'6'.repeat(64)}},r=await R.observeRelease(higher,attestation,{now:NOW,trust,existingBinding:null});
  assert.equal(r.highest_seen_raised,false);assert.equal(canonical(r.state.highest_seen),canonical(higher.highest_seen));
});

test('R5a exception modes are derived from durable H and F, and plan blockers never pass an unsafe start',async()=>{
  for(const m of vectors.modes)assert.deepEqual(R.deriveReleaseModes(m.target,{...clone(state),...(m.state_override??{})}),m.expect,m.name);
  assert.deepEqual(R.releasePlanBlockers(plan,attestation,trust,state,{now:NOW}),[]);
  assert.throws(()=>R.releasePlanBlockers(plan,attestation,trust,state),e=>e.status===400);
  const blocked={...clone(plan),preconditions:{...plan.preconditions,hand_edited:true,backup_verified:false,free_bytes:0,updater:[1,3,9],installed_schema:6,platform:{os:'macos',cpu:'x86_64',python:[3,12]}},modes:['select_below_seen']};
  assert.deepEqual(R.releasePlanBlockers(blocked,attestation,trust,{...clone(state),unresolved:{operation_id:'00000000-0000-4000-8000-000000000099',plan_sha256:'1'.repeat(64),phase:'unknown'}},{now:NOW}),
    ['HAND_EDITED','BACKUP_UNVERIFIED','INSUFFICIENT_SPACE','UNSUPPORTED_PLATFORM','UPDATER_TOO_OLD','SCHEMA_INCOMPATIBLE','UNRESOLVED_OPERATION','EXCEPTION_APPROVAL_REQUIRED']);
  // Unknown history, an unobserved target or the same installed identity hold the plan.
  const unknown={...clone(state),installed:null,highest_installed:null,highest_seen:null};
  assert.deepEqual(R.releasePlanBlockers(plan,attestation,trust,unknown,{now:NOW}),['BASELINE_MISSING','TARGET_NOT_OBSERVED']);
  assert.deepEqual(R.releasePlanBlockers(plan,attestation,trust,{...clone(state),highest_seen:{code_seq:41,release_id:'4'.repeat(64)}},{now:NOW}),['TARGET_NOT_OBSERVED']);
  assert.deepEqual(R.releasePlanBlockers(plan,attestation,trust,{...clone(state),installed:{...state.highest_seen},highest_installed:{...state.highest_seen}},{now:NOW}),['ALREADY_INSTALLED']);
  // Time: before the window, at its end, after plan expiry and with an old preflight witness.
  assert.deepEqual(R.releasePlanBlockers(plan,attestation,trust,state,{now:plan.window.starts_at-1}),['OUTSIDE_WINDOW']);
  assert.ok(R.releasePlanBlockers(plan,attestation,trust,state,{now:plan.window.ends_at}).includes('OUTSIDE_WINDOW'));
  assert.ok(R.releasePlanBlockers(plan,attestation,trust,state,{now:plan.expires_at}).includes('PLAN_EXPIRED'));
  assert.deepEqual(R.releasePlanBlockers(plan,attestation,trust,state,{now:plan.preconditions.observed_at+trust.policy.preflight_ttl_ms+1}),['PREFLIGHT_STALE']);
  // The freshness negative must fail on freshness itself, not on a stale hash.
  const stale=vectors.negative.find(v=>v.name==='Plan preflight older than policy').value;assert.equal(stale.precondition_sha256,await R.hashReleasePreconditions(stale.preconditions));
  // A plan cannot outlive the Attestation it binds; only that cap is broken here (Trust lives far longer).
  const outliving={...clone(plan),issued_at:attestation.expires_at-60000,expires_at:attestation.expires_at+60000};outliving.preconditions={...plan.preconditions,observed_at:outliving.issued_at};outliving.precondition_sha256=await R.hashReleasePreconditions(outliving.preconditions);
  assert.ok(outliving.expires_at<trust.expires_at&&outliving.expires_at-outliving.issued_at<=trust.policy.plan_ttl_ms);
  await rejects(()=>R.validateReleasePlan(outliving,{now:attestation.expires_at-30000,trust,attestation,state}));
  // ...nor the Trust: a Trust ending before the Attestation, with the plan inside every other bound.
  const shortTrust={...clone(trust),expires_at:NOW+20*60000},shortState={...clone(state),trust_digest:await R.hashReleaseTrust(shortTrust)};
  const pastTrust={...clone(plan),trust_digest:shortState.trust_digest};
  assert.ok(pastTrust.expires_at>shortTrust.expires_at&&pastTrust.expires_at<attestation.expires_at);
  await rejects(()=>R.validateReleasePlan(pastTrust,{now:NOW,trust:shortTrust,attestation,state:shortState}));
  assert.ok(await R.validateReleasePlan({...pastTrust,expires_at:shortTrust.expires_at},{now:NOW,trust:shortTrust,attestation,state:shortState}));
  // A future plan is a valid read-only record but cannot start.
  const future={...clone(plan),window:{starts_at:NOW+3600000,ends_at:NOW+7200000}};
  assert.ok(await R.validateReleasePlan(future,{now:NOW,trust,attestation,state}));assert.deepEqual(R.releasePlanBlockers(future,attestation,trust,state,{now:NOW}),['OUTSIDE_WINDOW']);
});

test('R5a semantic validators require the current time, snapshot caller values before awaiting and keep Trust shape-only checks separate',async()=>{
  await rejects(()=>R.validateReleaseAttestation(attestation,{trust}));
  await rejects(()=>R.validateReleasePlan(plan,{trust,attestation,state}));
  await rejects(()=>R.observeRelease(state,attestation,{trust,existingBinding:null}));
  assert.ok(R.validateReleaseTrust(trust));assert.throws(()=>R.validateReleaseTrust(trust,{allowExpired:'yes'}),e=>e.status===400);
  // Mutating the caller's objects after the call starts cannot change what is judged.
  const lower={...clone(state),highest_seen:{code_seq:41,release_id:'4'.repeat(64)}};
  const binding={stream_id:attestation.stream_id,code_seq:attestation.core.code_seq,release_id:'0'.repeat(64)};
  const observed=R.observeRelease(lower,attestation,{trust,existingBinding:binding,now:NOW});binding.release_id=attestation.release_id;
  await rejects(observed,409);
  const s=clone(state),p=clone(plan),pending=R.validateReleasePlan(p,{trust,attestation,state:s,now:NOW});s.tenant='changed';p.tenant='changed';
  assert.equal((await pending).tenant,state.tenant);
});

