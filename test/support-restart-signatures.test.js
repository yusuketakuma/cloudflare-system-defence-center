import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { canonical } from '../fleet/support/contracts.js';
import { digest } from '../src/security.js';
import { signRestartPayload, verifyRestartEnvelope } from '../fleet/support/restart-signatures.js';
import { verifySupportEnvelope } from '../fleet/support/signatures.js';

const fixture=JSON.parse(readFileSync(new URL('../contracts/support/restart-signature-vectors.json',import.meta.url),'utf8'));
const old=JSON.parse(readFileSync(new URL('../contracts/support/signature-vectors.json',import.meta.url),'utf8'));
const clone=structuredClone,encode=value=>Buffer.from(value).toString('base64url'),decode=value=>new Uint8Array(Buffer.from(value,'base64url'));
const vector=purpose=>fixture.vectors.find(value=>value.purpose===purpose),operation=()=>clone(vector('restart-operation').payload),envelope=()=>clone(vector('restart-operation').envelope);
const options=(changes={})=>({purpose:'restart-operation',keys:fixture.pinned_keys,now:fixture.now,expected:clone(fixture.expected),...changes});
const rejected=promise=>assert.rejects(promise,error=>error.status===401&&/^SUPPORT_SIGNATURE_/.test(error.code));
let runtimeKeys;
async function signingFixture() {
  // One cached in-memory key, created only when the parent's milestone suite runs; never persisted.
  runtimeKeys??=(async()=>{
    const pair=await crypto.subtle.generateKey({name:'RSA-PSS',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
    const kid='synthetic-restart-ephemeral',privateKey=encode(await crypto.subtle.exportKey('pkcs8',pair.privateKey));
    const keys=[{kid,purposes:['restart-operation','restart-execution-grant','restart-consent-preview'],spki:encode(await crypto.subtle.exportKey('spki',pair.publicKey)),not_before:Math.min(...fixture.vectors.map(value=>value.payload.issued_at))-1000,expires_at:fixture.now+3600000}];
    return {pair,kid,privateKey,keys,now:fixture.now};
  })();return runtimeKeys;
}

test('R4b public operation grant and consent-preview vectors require the new codec and all independent bindings',async()=>{
  assert.deepEqual(fixture.vectors.map(value=>value.purpose).sort(),['restart-consent-preview','restart-execution-grant','restart-operation']);
  assert.equal(Object.keys(fixture.expected).length,15);
  assert.equal(Object.keys(fixture).some(key=>/private/i.test(key)),false);
  for(const purpose of ['restart-operation','restart-execution-grant'])for(const key of ['preview_payload_hash','local_change_receipt_hash'])assert.match(vector(purpose).payload[key],/^[0-9a-f]{64}$/);
  for(const value of fixture.vectors){const verified=await verifyRestartEnvelope(value.envelope,options({purpose:value.purpose}));assert.equal(canonical(verified),value.payload_canonical);}
});

test('R4b PS256 input is exact prefix purpose kid decoded ASCII CJSON with RSA3072 e65537 salt32 and no final LF',async()=>{
  const pin=fixture.pinned_keys[0],key=await crypto.subtle.importKey('spki',decode(pin.spki),{name:'RSA-PSS',hash:'SHA-256'},false,['verify']);
  assert.equal(key.algorithm.modulusLength,3072);assert.deepEqual([...key.algorithm.publicExponent],[1,0,1]);
  for(const value of fixture.vectors){
    assert.equal(new TextDecoder().decode(decode(value.envelope.payload)),value.payload_canonical);assert.equal(value.signed_ascii,`SDC-SIGNED-v1\n${value.purpose}\n${pin.kid}\n${value.payload_canonical}`);assert.equal(value.signed_ascii.endsWith('\n'),false);
    assert.equal(await crypto.subtle.verify({name:'RSA-PSS',saltLength:32},key,decode(value.envelope.signature),new TextEncoder().encode(value.signed_ascii)),true);
    assert.equal(await crypto.subtle.verify({name:'RSA-PSS',saltLength:32},key,decode(value.envelope.signature),new TextEncoder().encode(value.signed_ascii+'\n')),false);
  }
});

test('R4b empty missing or incomplete expected bindings cannot turn verification into an unscoped signature check',async()=>{
  for(const expected of [undefined,null,{},[],JSON.stringify(fixture.expected)])await rejected(verifyRestartEnvelope(envelope(),options({expected})));
  for(const key of Object.keys(fixture.expected)){const expected=clone(fixture.expected);delete expected[key];await rejected(verifyRestartEnvelope(envelope(),options({expected})));}
  for(const key of ['service_id','expected_runtime_generation','effects_profile']){const expected=clone(fixture.expected);delete expected.params[key];await rejected(verifyRestartEnvelope(envelope(),options({expected})));}
});

test('R4b expected params and every registered target epoch service revision and extra binding use deep exact CJSON equality',async()=>{
  for(const [key,value]of Object.entries({tenant:'tenant-b',installation:'installation-b',device_id:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',environment:'other',case_id:'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',audience:'sdc:other',claim_id:'cccccccc-cccc-4ccc-8ccc-cccccccccccc',key_id:'dddddddd-dddd-4ddd-8ddd-dddddddddddd',realm_epoch:'synthetic-other-realm',policy_epoch:fixture.expected.policy_epoch+1,device_epoch:fixture.expected.device_epoch+1,case_epoch:fixture.expected.case_epoch+1,local_consent_epoch:fixture.expected.local_consent_epoch+1,service_revision:fixture.expected.service_revision+1}))await rejected(verifyRestartEnvelope(envelope(),options({expected:{...clone(fixture.expected),[key]:value}})));
  for(const params of [{...fixture.expected.params,service_id:'other'},{...fixture.expected.params,effects_profile:'other'},{...fixture.expected.params,expected_runtime_generation:'55555555555545559555555555555555'},{...fixture.expected.params,extra:true},[]])await rejected(verifyRestartEnvelope(envelope(),options({expected:{...clone(fixture.expected),params}})));
  await verifyRestartEnvelope(envelope(),options({expected:{...clone(fixture.expected),schema_version:operation().schema_version}}));
  const hashes={preview_payload_hash:operation().preview_payload_hash,local_change_receipt_hash:operation().local_change_receipt_hash};
  await verifyRestartEnvelope(envelope(),options({expected:{...clone(fixture.expected),...hashes}}));
  for(const key of Object.keys(hashes))await rejected(verifyRestartEnvelope(envelope(),options({expected:{...clone(fixture.expected),...hashes,[key]:'f'.repeat(64)}})));
  await rejected(verifyRestartEnvelope(envelope(),options({expected:{...clone(fixture.expected),unregistered:'synthetic'}})));
});

test('R4b pin lists explicitly contain only new restart purposes and reject old mixed unknown or duplicate entries',async()=>{
  const key=fixture.pinned_keys[0];
  for(const purposes of [['operation'],['execution-grant'],['consent-preview'],['restart-operation','operation'],['restart-operation','restart-operation'],['restart-operation','release'],[]])await rejected(verifyRestartEnvelope(envelope(),options({keys:[{...key,purposes}]})));
  await rejected(verifyRestartEnvelope(envelope(),options({keys:[key,key]})));await rejected(verifyRestartEnvelope(envelope(),options({keys:[key,...old.pinned_keys]})));
  await rejected(verifyRestartEnvelope(envelope(),options({keys:JSON.stringify(fixture.pinned_keys)})));
});

test('R4b purpose and typed record cannot substitute operation grant or consent-preview even with the same restart key',async()=>{
  for(const value of fixture.vectors)for(const purpose of fixture.vectors.map(entry=>entry.purpose).filter(entry=>entry!==value.purpose)){
    await rejected(verifyRestartEnvelope(value.envelope,options({purpose})));
    await rejected(verifyRestartEnvelope({...value.envelope,purpose},options({purpose})));
  }
  await rejected(verifyRestartEnvelope(envelope(),options({purpose:'release'})));
});

test('R4b and R4a codecs reject each other without widening legacy purpose or payload validators',async()=>{
  for(const value of fixture.vectors)await rejected(verifySupportEnvelope(value.envelope,{purpose:value.purpose,keys:fixture.pinned_keys,now:fixture.now,expected:{}}));
  for(const value of old.vectors){await rejected(verifyRestartEnvelope(value.envelope,options({purpose:value.purpose})));await rejected(verifyRestartEnvelope({...value.envelope,purpose:'restart-operation'},options()));}
});

test('R4b signature survives no signed target mutation even when an attacker recomputes the public payload hash',async()=>{
  const value=operation();value.params.expected_runtime_generation='55555555555545559555555555555555';
  value.payload_hash=await digest(canonical(Object.fromEntries(Object.entries(value).filter(([key])=>key!=='payload_hash'))));
  await rejected(verifyRestartEnvelope({...envelope(),payload:encode(canonical(value))},options({expected:{...clone(fixture.expected),params:clone(value.params)}})));
  const sig=envelope().signature;await rejected(verifyRestartEnvelope({...envelope(),signature:(sig[0]==='A'?'B':'A')+sig.slice(1)},options()));
});

test('R4b envelope algorithm kid extra fields duplicate keys and unknown discovery material are rejected',async()=>{
  for(const changes of [{alg:'RS256'},{kid:'unknown'},{kid:'synthetic\nkid'},{url:'https://synthetic.invalid/key'},{private_key:'synthetic-not-a-key'}])await rejected(verifyRestartEnvelope({...envelope(),...changes},options()));
  const text=JSON.stringify(envelope());await rejected(verifyRestartEnvelope(text.replace('{','{"alg":"PS256",'),options()));
  await rejected(verifyRestartEnvelope(envelope(),options({keys:[{...fixture.pinned_keys[0],url:'https://synthetic.invalid/key'}]})));
});

test('R4b noncanonical payload UTF8 BOM padding oversized input and malformed signature lengths are rejected',async()=>{
  const value=vector('restart-operation');
  for(const raw of [JSON.stringify(operation(),null,2),value.payload_canonical+'\n','\ufeff'+value.payload_canonical,value.payload_canonical.replace('{','{"type":"service.restart",')])await rejected(verifyRestartEnvelope({...envelope(),payload:encode(raw)},options()));
  await rejected(verifyRestartEnvelope({...envelope(),payload:encode(new Uint8Array([255]))},options()));await rejected(verifyRestartEnvelope({...envelope(),payload:envelope().payload+'='},options()));
  await rejected(verifyRestartEnvelope({...envelope(),payload:'a'.repeat(12000)},options()));await rejected(verifyRestartEnvelope({...envelope(),signature:encode(new Uint8Array(383))},options()));
  await rejected(verifyRestartEnvelope(' '.repeat(16385),options()));await rejected(verifyRestartEnvelope(new Uint8Array([255]),options()));
});

test('R4b pin coverage and current expiry bind the whole record and never accept a future pin or partial lifetime',async()=>{
  const key=fixture.pinned_keys[0];
  for(const changes of [{not_before:fixture.now+1},{expires_at:operation().expires_at-1},{spki:'invalid'},{kid:'other'},{not_before:-0}])await rejected(verifyRestartEnvelope(envelope(),options({keys:[{...key,...changes}]})));
  await rejected(verifyRestartEnvelope(envelope(),options({keys:[]})));
});

test('R4b historical verification is explicit and never permits a not-yet-valid operation or new signing',async()=>{
  const now=fixture.pinned_keys[0].expires_at+1;
  await rejected(verifyRestartEnvelope(envelope(),options({now})));assert.equal((await verifyRestartEnvelope(envelope(),options({now,allowExpired:true}))).operation_id,operation().operation_id);
  await rejected(verifyRestartEnvelope(envelope(),options({now:operation().not_before-1,allowExpired:true})));await rejected(verifyRestartEnvelope(envelope(),options({allowExpired:'true'})));
});

test('R4b internal signer produces only the three typed restart records and matches the pinned public key',async()=>{
  const material=await signingFixture();
  for(const value of fixture.vectors){const signed=await signRestartPayload(value.payload,{...material,purpose:value.purpose});assert.equal(canonical(await verifyRestartEnvelope(signed,options({purpose:value.purpose,keys:material.keys}))),value.payload_canonical);}
});

test('R4b signer rejects arbitrary bytes invalid typed hashes old-purpose pins and expired typed records',async()=>{
  const material=await signingFixture();
  for(const [payload,purpose]of [[{arbitrary:'bytes'},'restart-operation'],[operation(),'operation'],[{...operation(),payload_hash:'0'.repeat(64)},'restart-operation']])await rejected(signRestartPayload(payload,{...material,purpose}));
  for(const purpose of ['restart-operation','restart-execution-grant'])for(const key of ['preview_payload_hash','local_change_receipt_hash']) {
    const value=clone(vector(purpose).payload);delete value[key];await rejected(signRestartPayload(value,{...material,purpose}));
    await rejected(signRestartPayload({...vector(purpose).payload,[key]:'invalid'},{...material,purpose}));
  }
  const preview=clone(vector('restart-consent-preview').payload);preview.change_binding_hash='0'.repeat(64);await rejected(signRestartPayload(preview,{...material,purpose:'restart-consent-preview'}));
  await rejected(signRestartPayload(operation(),{...material,purpose:'restart-operation',now:operation().expires_at}));
  await rejected(signRestartPayload(operation(),{...material,purpose:'restart-operation',keys:[{...material.keys[0],purposes:['operation']}]}));
  await rejected(signRestartPayload(operation(),{...material,purpose:'restart-operation',privateKey:'invalid'}));
});

test('R4b PSS salt length and SHA256 restrictions reject otherwise correctly sized restart signatures',async()=>{
  const material=await signingFixture(),signed=await signRestartPayload(operation(),{...material,purpose:'restart-operation'}),bytes=new TextEncoder().encode(`SDC-SIGNED-v1\nrestart-operation\n${material.kid}\n${canonical(operation())}`);
  const salt20=await crypto.subtle.sign({name:'RSA-PSS',saltLength:20},material.pair.privateKey,bytes);await rejected(verifyRestartEnvelope({...signed,signature:encode(salt20)},options({keys:material.keys})));
  const otherHash=await crypto.subtle.importKey('pkcs8',decode(material.privateKey),{name:'RSA-PSS',hash:'SHA-384'},false,['sign']);const sha384=await crypto.subtle.sign({name:'RSA-PSS',saltLength:32},otherHash,bytes);await rejected(verifyRestartEnvelope({...signed,signature:encode(sha384)},options({keys:material.keys})));
});

test('R4b signer and verifier snapshot nested caller target bindings before asynchronous hash or crypto work',async()=>{
  const material=await signingFixture(),value=operation(),promise=signRestartPayload(value,{...material,purpose:'restart-operation'});value.params.expected_runtime_generation='55555555555545559555555555555555';
  const signed=await promise;assert.equal((await verifyRestartEnvelope(signed,options({keys:material.keys}))).params.expected_runtime_generation,fixture.expected.params.expected_runtime_generation);
  const expected=clone(fixture.expected);expected.params.effects_profile='other';const verification=verifyRestartEnvelope(signed,options({keys:material.keys,expected}));expected.params.effects_profile=fixture.expected.params.effects_profile;await rejected(verification);
});
