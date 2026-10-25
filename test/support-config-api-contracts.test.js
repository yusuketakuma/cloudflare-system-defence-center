import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { canonical } from '../fleet/support/contracts.js';
import { CONFIG_PURPOSES, CONFIG_STATES, CONFIG_LIMITS, validateConfigAuthorizationChain, hashConfigIntent, hashConfigApproval, hashConfigPreview, hashConfigLocalChangeReceipt, hashConfigPayload } from '../fleet/support/config-wire.js';

const apiURL=new URL('../contracts/support/config-api.schema.json',import.meta.url),openURL=new URL('../docs/api/configuration-openapi.yaml',import.meta.url);
const documents=new Map(),document=url=>{if(!documents.has(url.href))documents.set(url.href,JSON.parse(readFileSync(url,'utf8')));return documents.get(url.href);};
const schema=document(apiURL),fixture=document(new URL('../contracts/support/config-api-vectors.json',import.meta.url)),api=document(openURL);
const wireVectors=document(new URL('config-wire-vectors.json',apiURL));
const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v),equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
function resolve(reference,base) {
  const url=new URL(reference,base),pointer=url.hash.slice(1);url.hash='';assert.equal(url.protocol,'file:');
  let v=document(url);for(const p of pointer.split('/').slice(1))v=v?.[decodeURIComponent(p)];assert.notEqual(v,undefined,reference);return {value:v,url};
}
// Closed keyword subset shared with the other contract tests; cross-file references resolve offline. Shape only.
function matches(d,v,base=apiURL) {
  if(d.$ref){const t=resolve(d.$ref,base);if(!matches(t.value,v,t.url))return false;}
  if('const'in d&&!equal(v,d.const))return false;if(d.enum&&!d.enum.some(e=>equal(v,e)))return false;
  if(d.oneOf&&d.oneOf.filter(e=>matches(e,v,base)).length!==1)return false;
  if(d.type){const ok={object:object(v),array:Array.isArray(v),string:typeof v==='string',integer:Number.isInteger(v),boolean:typeof v==='boolean',null:v===null}[d.type];if(!ok)return false;}
  if(typeof v==='number'&&(d.minimum!==undefined&&v<d.minimum||d.maximum!==undefined&&v>d.maximum))return false;
  if(typeof v==='string'&&(d.pattern&&!new RegExp(d.pattern).test(v)||d.maxLength!==undefined&&v.length>d.maxLength))return false;
  if(Array.isArray(v)&&(d.minItems!==undefined&&v.length<d.minItems||d.maxItems!==undefined&&v.length>d.maxItems||d.items&&!v.every(x=>matches(d.items,x,base))))return false;
  if(object(v)){if(d.required?.some(k=>!Object.hasOwn(v,k)))return false;if(d.additionalProperties===false&&Object.keys(v).some(k=>!Object.hasOwn(d.properties??{},k)))return false;
    if(Object.entries(d.properties??{}).some(([k,e])=>Object.hasOwn(v,k)&&!matches(e,v[k],base)))return false;}
  return true;
}
const valid=(name,v)=>matches(schema.$defs[name],v);
const bytes=v=>new TextEncoder().encode(JSON.stringify(v)).byteLength;
const b64=s=>Buffer.from(s).toString('base64url');

test('R4c-2 API wrapper vectors match only their closed definitions',()=>{
  assert.equal(fixture.positive.length,12);assert.equal(fixture.negative.length,22);
  for(const e of fixture.positive)assert.equal(valid(e.definition,e.value),true,e.name);
  for(const e of fixture.negative)assert.equal(valid(e.definition,e.value),false,e.name);
  (function closed(v){if(!v||typeof v!=='object')return;if(v.type==='object'){assert.equal(v.additionalProperties,false);assert.deepEqual([...v.required].sort(),Object.keys(v.properties).sort());}Object.values(v).forEach(closed);})(schema);
});

test('R4c-2 wrappers carry the accepted gold chain unchanged and envelopes hold exactly its CJSON payload',async()=>{
  const chain=wireVectors.positive.find(v=>v.name==='Authorization chain').value;
  assert.ok(await validateConfigAuthorizationChain(chain,{now:wireVectors.now}));
  const poll=fixture.positive.find(v=>v.name==='Poll result').value,grant=fixture.positive.find(v=>v.name==='Grant result').value,preview=fixture.positive.find(v=>v.name==='Preview result').value;
  for(const [k,r] of [['intent',poll.context.intent],['approval',poll.context.approval],['acceptance',poll.context.acceptance],['admission',grant.admission]])assert.equal(canonical(r),canonical(chain[k]),k);
  assert.equal(Buffer.from(poll.context.operation.payload,'base64url').toString(),canonical(chain.operation));
  assert.equal(Buffer.from(grant.grant.payload,'base64url').toString(),canonical(chain.grant));
  assert.equal(Buffer.from(preview.preview.payload,'base64url').toString(),canonical(chain.preview));
  assert.deepEqual(schema.$defs.Envelope.properties.purpose.enum,CONFIG_PURPOSES);
  assert.deepEqual(['PreviewEnvelope','OperationEnvelope','GrantEnvelope'].map(k=>schema.$defs[k].properties.purpose.const),CONFIG_PURPOSES);
  for(const [def,own] of [['PreviewResult',preview],['PollResult',poll],['GrantResult',grant]])assert.equal(valid(def,own),true,def);assert.deepEqual(schema.$defs.OperationView.properties.state.enum,CONFIG_STATES);
  assert.equal(schema['x-admin-read-max'],CONFIG_LIMITS.case_operations);
});

// Longest valid value per keyword: const kept, longest enum (the original when it already ties), false over true, and the chosen oneOf branch.
// Integers bounded only by the safe range all move by one shared offset, so every equality/ordering survives while each reaches 16 digits; tighter bounds keep the original value.
function maximize(d,v,base,offset) {
  if(d.$ref){const t=resolve(d.$ref,base);return maximize(t.value,v,t.url,offset);}
  if('const'in d)return d.const;
  if(d.enum){const top=Math.max(...d.enum.map(e=>JSON.stringify(e).length));return JSON.stringify(v).length===top?v:d.enum.find(e=>JSON.stringify(e).length===top);}
  if(d.oneOf){const branch=d.oneOf.find(e=>matches(e,v,base));return branch?maximize(branch,v,base,offset):v;}
  if(typeof v==='boolean')return false;
  if(Number.isInteger(v))return d.maximum===undefined||d.maximum>=Number.MAX_SAFE_INTEGER?(offset===null?Number.MAX_SAFE_INTEGER:v+offset):v;
  if(Array.isArray(v))return d.items?v.map(x=>maximize(d.items,x,base,offset)):v;
  if(object(v))return Object.fromEntries(Object.entries(v).map(([k,x])=>[k,d.properties?.[k]?maximize(d.properties[k],x,base,offset):x]));
  return v;
}
const ints=v=>Number.isInteger(v)?[v]:v&&typeof v==='object'?Object.values(v).flatMap(ints):[];

test('R4c-2 worst-case responses with every field at its longest valid value stay within the 16 KiB budget',async()=>{
  const gold=wireVectors.positive.find(v=>v.name==='Authorization chain').value,wire=new URL('config-wire.schema.json',apiURL);
  const defs={intent:'Intent',approval:'Approval',preview:'ConsentPreview',receipt:'LocalChangeReceipt',acceptance:'Acceptance',operation:'Operation',admission:'Admission',grant:'ExecutionGrant'};
  assert.deepEqual(Object.keys(gold).sort(),Object.keys(defs).sort());
  const offset=Number.MAX_SAFE_INTEGER-Math.max(...ints(gold),wireVectors.now),chain={};
  for(const [k,r] of Object.entries(gold)) {
    const def={$ref:`#/$defs/${defs[k]}`};chain[k]=maximize(def,r,wire,offset);
    const longest={tenant:'t'.repeat(64),installation:'i'.repeat(64),environment:'e'.repeat(32),audience:'a'.repeat(100),realm_epoch:'r'.repeat(128)};
    for(const [f,x] of Object.entries(longest))if(Object.hasOwn(chain[k],f))chain[k][f]=x;
  }
  // Rebind every hash in dependency order; the maximal chain must be legal under the pure validator, not only shape- and size-valid.
  const spread=(field,value,source)=>{for(const [k,r] of Object.entries(chain))if(k!==source&&Object.hasOwn(r,field))r[field]=value;};
  spread('intent_hash',await hashConfigIntent(chain.intent),'intent');
  chain.approval.approval_hash=await hashConfigApproval(chain.approval);spread('approval_hash',chain.approval.approval_hash,'approval');
  spread('preview_payload_hash',await hashConfigPreview(chain.preview),'preview');
  spread('local_change_receipt_hash',await hashConfigLocalChangeReceipt(chain.receipt),'receipt');
  chain.operation.payload_hash=await hashConfigPayload(chain.operation);spread('payload_hash',chain.operation.payload_hash,'operation');
  for(const [k,name] of Object.entries(defs))assert.equal(matches({$ref:`#/$defs/${name}`},chain[k],wire),true,k);
  assert.ok(await validateConfigAuthorizationChain(chain,{now:wireVectors.now+offset}));
  assert.deepEqual(chain.intent.changes,gold.intent.changes);
  assert.ok(ints(chain).every(n=>Number.isSafeInteger(n)&&(String(n).length===16||[30,60].includes(n))),'every safe-range integer reaches 16 digits');
  const env=(purpose,p)=>({alg:'PS256',kid:'k'.repeat(64),purpose,payload:b64(canonical(p)),signature:'A'.repeat(512)});
  const sv=r=>`sdc.support.config-${r}-response.v1`,rid='00000000-0000-4000-8000-000000000999';
  const poll={schema_version:sv('poll'),context:{intent:chain.intent,approval:chain.approval,acceptance:chain.acceptance,operation:env('config-operation',chain.operation),admission:chain.admission},request_id:rid};
  const grant={schema_version:sv('grant'),admission:chain.admission,grant:env('config-execution-grant',chain.grant),request_id:rid};
  const preview={schema_version:sv('preview'),intent:chain.intent,approval:chain.approval,preview:env('config-consent-preview',chain.preview),request_id:rid};
  const view=maximize(schema.$defs.OperationView,{state:'proposed',state_revision:0,slot_held:true,integrity_hold:true,cleanup_requested:true},apiURL,null);
  const report=maximize(schema.$defs.ReportRef,{report_id:rid,outcome_hash:'f'.repeat(64),sequence:0,phase:'apply',state:'applied'},apiURL,null);
  assert.equal(view.state.length,Math.max(...CONFIG_STATES.map(x=>x.length)));assert.equal(view.slot_held,false);
  const read={schema_version:sv('read'),case_id:rid,device_id:rid,operations:Array.from({length:CONFIG_LIMITS.case_operations},()=>({operation_id:rid,config_profile_id:'support-poll',base_revision:Number.MAX_SAFE_INTEGER,
    changes:chain.intent.changes,effect_expires_at:Number.MAX_SAFE_INTEGER,intent_hash:'f'.repeat(64),approval_hash:'f'.repeat(64),operation:view,report})),request_id:rid};
  const accept={control:maximize(schema.$defs.AcceptRequest.properties.control,fixture.positive.find(v=>v.name==='Accept request').value.control,apiURL,offset),receipt:chain.receipt};
  for(const [name,def,v] of [['poll','PollResult',poll],['grant','GrantResult',grant],['preview','PreviewResult',preview],['read','ReadResult',read],['accept request','AcceptRequest',accept]]) {
    assert.equal(valid(def,v),true,name);assert.ok(bytes(v)<=schema["x-max-response-bytes"],`${name} ${bytes(v)}`);
  }
});

test('R4c-2 OpenAPI exposes exactly the designed POST routes with closed results and never reuses earlier routes',()=>{
  const device=['cases/preview','cases/accept','requests/poll','operations/admit','operations/grant','operations/report','operations/status'].map(p=>'/v2/support/configurations/'+p);
  const admin=['propose','approve','revoke','read'].map(p=>'/admin/v1/support/configurations/operations/'+p);
  assert.deepEqual(Object.keys(api.paths).sort(),[...device,...admin].sort());
  const old=['restart-openapi.yaml','restart-registration-openapi.yaml','transfer-openapi.yaml','provision-openapi.yaml','diagnostics-openapi.yaml'].flatMap(f=>Object.keys(document(new URL(f,openURL)).paths));
  for(const [path,item] of Object.entries(api.paths)) {
    assert.deepEqual(Object.keys(item),['post']);assert.ok(!old.includes(path),path);const op=item.post;
    assert.deepEqual(op.security,[path.startsWith('/v2/')?{DeviceHMAC:[]}:{AccessJWT:[]}]);assert.equal(op['x-max-raw-bytes'],16384);
    resolve(op.requestBody.content['application/json'].schema.$ref,openURL);
    for(const [status,r] of Object.entries(op.responses)){const x=r.$ref?resolve(r.$ref,openURL).value:r;assert.equal(x.headers['Cache-Control'].schema.const,'no-store');
      const t=resolve(x.content['application/json'].schema.$ref,openURL).value;assert.ok(Object.hasOwn(t.properties,'request_id'),path+status);}
  }
  assert.equal(api.paths['/v2/support/configurations/cases/accept'].post.requestBody.content['application/json'].schema.$ref.endsWith('AcceptRequest'),true);
});
