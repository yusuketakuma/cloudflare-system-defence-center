import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { canonical, hashConsentBinding, validateConsentPreview, validateTypedPayload } from '../fleet/support/contracts.js';
import { signSupportPayload, verifySupportEnvelope } from '../fleet/support/signatures.js';

const fixture=JSON.parse(readFileSync(new URL('../contracts/support/consent-preview-vectors.json',import.meta.url),'utf8'));
const previous=JSON.parse(readFileSync(new URL('../contracts/support/signature-vectors.json',import.meta.url),'utf8'));
const clone=structuredClone,preview=()=>clone(fixture.vectors[0].payload),envelope=()=>clone(fixture.vectors[0].envelope);
const encode=v=>Buffer.from(v).toString('base64url'),decode=v=>new Uint8Array(Buffer.from(v,'base64url'));
const opts={now:fixture.now},invalid=fn=>assert.throws(fn,e=>e.status===400);
const rejected=promise=>assert.rejects(promise,e=>e.status===401&&/^SUPPORT_SIGNATURE_/.test(e.code));
const options=(changes={})=>({purpose:'consent-preview',keys:fixture.pinned_keys,now:fixture.now,expected:{
  product:'hermes-mcs',audience:'sdc:synthetic',tenant:'tenant-a',installation:'installation-a',device_id:'22222222-2222-4222-8222-222222222222',
  environment:'synthetic',case_id:'33333333-3333-4333-8333-333333333333',claim_id:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
  key_id:'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',realm_epoch:'synthetic-realm-1',policy_epoch:1,device_epoch:1,case_epoch:1,local_consent_epoch:1,
},...changes});
let runtimeKeys;
async function signingFixture() {
  runtimeKeys??=(async()=>{
    const pair=await crypto.subtle.generateKey({name:'RSA-PSS',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
    const kid='synthetic-preview-ephemeral',privateKey=encode(await crypto.subtle.exportKey('pkcs8',pair.privateKey));
    const keys=[{kid,purposes:['operation','execution-grant','consent-preview'],spki:encode(await crypto.subtle.exportKey('spki',pair.publicKey)),not_before:fixture.now-1,expires_at:fixture.now+3600000}];
    return {kid,privateKey,keys,now:fixture.now};
  })();
  return runtimeKeys;
}

test('R4 preview closed public vector preserves canonical bytes and independent binding digest',async()=>{
  const v=preview(),vector=fixture.vectors[0];assert.equal(validateConsentPreview(v,opts),v);
  assert.equal(validateTypedPayload('consent-preview',v,opts),v);assert.equal(canonical(v),vector.payload_canonical);
  const excluded=new Set(['preview_id','issued_at','not_before','expires_at','consent_binding_hash']);
  assert.equal(canonical(Object.fromEntries(Object.entries(v).filter(([key])=>!excluded.has(key)))),vector.binding_canonical);
  const independent=Buffer.from(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(vector.binding_canonical))).toString('hex');
  assert.equal(await hashConsentBinding(v),independent);assert.equal(independent,v.consent_binding_hash);
  const unsigned=preview();delete unsigned.consent_binding_hash;assert.equal(await hashConsentBinding(unsigned),independent);
});
test('R4 preview strict JSON rejects duplicate escaped fields nonASCII invalid UTF8 and unsupported input',()=>{
  const text=canonical(preview());assert.equal(validateConsentPreview(new TextEncoder().encode(text),opts).preview_id,preview().preview_id);
  invalid(()=>validateConsentPreview(text.replace('"product":"hermes-mcs"','"product":"hermes-mcs","pr\\u006fduct":"hermes-mcs"'),opts));
  for(const raw of ['\ufeff'+text,new Uint8Array([255]),'[]',text+' trailing'])invalid(()=>validateConsentPreview(raw,opts));
  invalid(()=>validateConsentPreview({...preview(),label:'synthetic-display-name'},opts));
  invalid(()=>validateConsentPreview({...preview(),tenant:'非ASCII'},opts));
});
test('R4 preview diagnostic and actor arrays require bounded nonempty unique ASCII order',()=>{
  const v=preview();
  for(const diagnostic_ids of [[],[...v.diagnostic_ids].reverse(),[v.diagnostic_ids[0],v.diagnostic_ids[0]],['unregistered'],[...v.diagnostic_ids,'runtime.status.v1']])invalid(()=>validateConsentPreview({...v,diagnostic_ids},opts));
  for(const operator_refs of [[],[...v.operator_refs].reverse(),[v.operator_refs[0],v.operator_refs[0]],['invalid'],Array.from({length:17},(_,i)=>i.toString(16).padStart(64,'0'))])invalid(()=>validateConsentPreview({...v,operator_refs},opts));
  validateConsentPreview({...v,diagnostic_ids:[v.diagnostic_ids[0]],operator_refs:Array.from({length:16},(_,i)=>i.toString(16).padStart(64,'0'))},opts);
});
test('R4 preview requires every scope claim key epoch and fixed capability without PII fields',()=>{
  const v=preview();
  for(const key of Object.keys(v)){const missing=preview();delete missing[key];invalid(()=>validateConsentPreview(missing,opts));}
  for(const change of [{schema_version:'sdc.support.operation.v1'},{product:'other'},{audience:'https://synthetic.invalid'},{tenant:'tenant-a/path'},{installation:'other/path'},
    {device_id:'invalid'},{case_id:'invalid'},{preview_id:'99999999-9999-1999-8999-999999999999'},{claim_id:'invalid'},{key_id:'invalid'},
    {environment:'other/path'},{realm_epoch:null},{policy_epoch:0},{device_epoch:0},{case_epoch:1.5},{local_consent_epoch:Number.MAX_SAFE_INTEGER+1},
    {purpose_code:'UNREGISTERED'},{capability_revision:'other'},{consent_revision:'other'},{approved_by:'not-a-hash'},{consent_binding_hash:'A'.repeat(64)},
    {operator_name:'synthetic-display-name'},{url:'https://synthetic.invalid'},{secret:'synthetic-secret'}])invalid(()=>validateConsentPreview({...v,...change},opts));
});
test('R4 preview bounds five-minute signature and thirty-minute consent independently',()=>{
  const v=preview();validateConsentPreview(v,opts);
  for(const change of [{expires_at:v.issued_at+300001},{not_before:v.issued_at-1},{not_before:v.expires_at},
    {consent_expires_at:v.issued_at+1800001},{consent_expires_at:v.expires_at-1},{issued_at:-0},{expires_at:0.5},{consent_expires_at:Number.MAX_SAFE_INTEGER+1}])invalid(()=>validateConsentPreview({...v,...change},opts));
  invalid(()=>validateConsentPreview(v,{now:v.expires_at}));invalid(()=>validateConsentPreview(v,{now:v.not_before-1,allowExpired:true}));
  assert.equal(validateConsentPreview(v,{now:v.expires_at,allowExpired:true}),v);
  assert.equal(validateConsentPreview(v,{checkTime:false}),v);invalid(()=>validateConsentPreview(v,{now:NaN}));
});
test('R4 preview binding excludes only transient envelope identity and signature times',async()=>{
  const v=preview(),hash=await hashConsentBinding(v);
  for(const change of [{preview_id:'88888888-8888-4888-8888-888888888888'},{issued_at:v.issued_at+1,not_before:v.not_before+1},{not_before:v.not_before+1},{expires_at:v.expires_at-1},{consent_binding_hash:'f'.repeat(64)}])assert.equal(await hashConsentBinding({...v,...change}),hash);
  for(const change of [{audience:'sdc:other'},{tenant:'tenant-b'},{installation:'installation-b'},{device_id:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'},
    {environment:'other'},{case_id:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'},{claim_id:'cccccccc-cccc-4ccc-8ccc-cccccccccccc'},
    {key_id:'cccccccc-cccc-4ccc-8ccc-cccccccccccc'},{purpose_code:'NOTIFICATION_FAILURE'},{diagnostic_ids:v.diagnostic_ids.slice(1)},
    {operator_refs:v.operator_refs.slice(1)},{approved_by:'f'.repeat(64)},{realm_epoch:'synthetic-realm-2'},{policy_epoch:2},{device_epoch:2},
    {case_epoch:2},{local_consent_epoch:2},{consent_expires_at:v.consent_expires_at-1}])assert.notEqual(await hashConsentBinding({...v,...change}),hash);
  await assert.rejects(hashConsentBinding({...v,unknown:true}));
});
test('R4 preview public PS256 vector uses exact purpose prefix SPKI3072 and salt32',async()=>{
  const vector=fixture.vectors[0],pin=fixture.pinned_keys[0];
  assert.equal(new TextDecoder().decode(decode(vector.envelope.payload)),vector.payload_canonical);
  assert.equal(vector.signed_ascii,`SDC-SIGNED-v1\nconsent-preview\n${pin.kid}\n${vector.payload_canonical}`);assert.ok(!vector.signed_ascii.endsWith('\n'));
  const key=await crypto.subtle.importKey('spki',decode(pin.spki),{name:'RSA-PSS',hash:'SHA-256'},false,['verify']);
  assert.equal(key.algorithm.modulusLength,3072);assert.deepEqual([...key.algorithm.publicExponent],[1,0,1]);
  assert.equal(await crypto.subtle.verify({name:'RSA-PSS',saltLength:32},key,decode(vector.envelope.signature),new TextEncoder().encode(vector.signed_ascii)),true);
  assert.equal(canonical(await verifySupportEnvelope(envelope(),options())),vector.payload_canonical);
});
test('R4 preview pin explicitly opts into third purpose and never upgrades old two-purpose pins',async()=>{
  const key=fixture.pinned_keys[0];
  for(const purposes of [['operation','execution-grant'],[],['consent-preview','consent-preview'],['operation','execution-grant','consent-preview','release'],['release']])await rejected(verifySupportEnvelope(envelope(),options({keys:[{...key,purposes}]})));
  await verifySupportEnvelope(envelope(),options({keys:[{...key,purposes:['consent-preview']}]}));
  for(const purpose of ['release','unknown','operation','execution-grant'])await rejected(verifySupportEnvelope(envelope(),options({purpose})));
});
test('R4 operation grant and preview payload types cannot substitute for each other',async()=>{
  for(const old of previous.vectors) {
    invalid(()=>validateTypedPayload('consent-preview',old.payload,opts));
    await rejected(verifySupportEnvelope({...envelope(),payload:encode(canonical(old.payload))},options()));
    await rejected(verifySupportEnvelope({...old.envelope,purpose:'consent-preview'},options({keys:previous.pinned_keys})));
  }
  for(const purpose of ['operation','execution-grant']) {
    invalid(()=>validateTypedPayload(purpose,preview(),opts));
    await rejected(verifySupportEnvelope({...envelope(),purpose},options({purpose})));
  }
});
test('R4 preview current registered bindings reject scope claim key and epoch mismatch',async()=>{
  for(const expected of [undefined,null,{tenant:'tenant-b'},{installation:'installation-b'},{device_id:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'},
    {environment:'other'},{case_id:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'},{claim_id:'cccccccc-cccc-4ccc-8ccc-cccccccccccc'},
    {key_id:'cccccccc-cccc-4ccc-8ccc-cccccccccccc'},{audience:'sdc:other'},{realm_epoch:'old'},{policy_epoch:2},{device_epoch:2},{case_epoch:2},{local_consent_epoch:2},
    {consent_binding_hash:'0'.repeat(64)},{diagnostic_ids:preview().diagnostic_ids}])await rejected(verifySupportEnvelope(envelope(),options({expected})));
});
test('R4 preview rejects tampering even after an attacker recomputes binding hash',async()=>{
  const v=preview();v.operator_refs=['f'.repeat(64)];v.consent_binding_hash=await hashConsentBinding(v);
  await rejected(verifySupportEnvelope({...envelope(),payload:encode(canonical(v))},options()));
  const bad=preview();bad.consent_binding_hash='0'.repeat(64);
  await rejected(verifySupportEnvelope({...envelope(),payload:encode(canonical(bad))},options()));
  const sig=envelope().signature;await rejected(verifySupportEnvelope({...envelope(),signature:(sig[0]==='A'?'B':'A')+sig.slice(1)},options()));
});
test('R4 preview expired verification is explicit and pinned key covers full preview lifetime',async()=>{
  const key=fixture.pinned_keys[0],v=preview();
  await rejected(verifySupportEnvelope(envelope(),options({now:v.expires_at})));
  await verifySupportEnvelope(envelope(),options({now:v.expires_at,allowExpired:true}));
  await rejected(verifySupportEnvelope(envelope(),options({now:v.issued_at-1,allowExpired:true})));
  for(const change of [{not_before:v.issued_at+1},{expires_at:v.expires_at-1}])await rejected(verifySupportEnvelope(envelope(),options({keys:[{...key,...change}]})));
});
test('R4 preview typed signer verifies binding hash and snapshots actor arrays before awaits',async()=>{
  const material=await signingFixture(),v=preview(),signing=signSupportPayload(v,{...material,purpose:'consent-preview'});
  v.operator_refs=['f'.repeat(64)];
  const signed=await signing;assert.deepEqual((await verifySupportEnvelope(signed,options({keys:material.keys}))).operator_refs,preview().operator_refs);
  await rejected(signSupportPayload({...preview(),consent_binding_hash:'0'.repeat(64)},{...material,purpose:'consent-preview'}));
  await rejected(signSupportPayload(preview(),{...material,purpose:'consent-preview',keys:material.keys.map(k=>({...k,purposes:['operation','execution-grant']}))}));
  await rejected(signSupportPayload(previous.vectors[0].payload,{...material,purpose:'consent-preview'}));
});
