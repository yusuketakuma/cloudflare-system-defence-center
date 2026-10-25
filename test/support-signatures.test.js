import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { canonical, hashPayload } from '../fleet/support/contracts.js';
import { signSupportPayload, verifySupportEnvelope } from '../fleet/support/signatures.js';

const fixture=JSON.parse(readFileSync(new URL('../contracts/support/signature-vectors.json',import.meta.url),'utf8'));
const clone=structuredClone,operation=()=>clone(fixture.vectors[0].payload),envelope=()=>clone(fixture.vectors[0].envelope);
const decode=value=>new Uint8Array(Buffer.from(value,'base64url')),encode=value=>Buffer.from(value).toString('base64url');
const options=(changes={})=>({purpose:'operation',keys:fixture.pinned_keys,now:fixture.now,expected:{tenant:'tenant-a',device_id:operation().device_id,case_id:operation().case_id,realm_epoch:'synthetic-realm-1',payload_hash:operation().payload_hash,audience:'sdc:synthetic'},...changes});
const rejected=promise=>assert.rejects(promise,error=>error.status===401&&/^SUPPORT_SIGNATURE_/.test(error.code));
let runtimeKeys;
async function signingFixture() {
  runtimeKeys??=(async()=>{
    const pair=await crypto.subtle.generateKey({name:'RSA-PSS',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
    const kid='synthetic-ephemeral',privateKey=encode(await crypto.subtle.exportKey('pkcs8',pair.privateKey));
    const keys=[{kid,purposes:['operation','execution-grant'],spki:encode(await crypto.subtle.exportKey('spki',pair.publicKey)),not_before:fixture.now-1,expires_at:fixture.now+3600000}];
    return {pair,kid,privateKey,keys,now:fixture.now};
  })();
  return runtimeKeys;
}

test('R4a PS256 public operation and grant vectors verify without any private fixture',async()=>{
  for(const vector of fixture.vectors) {
    const value=await verifySupportEnvelope(vector.envelope,options({purpose:vector.purpose,expected:{tenant:'tenant-a',device_id:vector.payload.device_id,payload_hash:vector.payload.payload_hash}}));
    assert.equal(canonical(value),vector.payload_canonical);assert.ok(!Object.hasOwn(fixture,'private_key'));
  }
});
test('R4a signature input is exact ASCII prefix followed by decoded CJSON and no final LF',async()=>{
  const pinned=fixture.pinned_keys[0],key=await crypto.subtle.importKey('spki',decode(pinned.spki),{name:'RSA-PSS',hash:'SHA-256'},false,['verify']);
  assert.equal(key.algorithm.modulusLength,3072);assert.deepEqual([...key.algorithm.publicExponent],[1,0,1]);
  for(const vector of fixture.vectors) {
    assert.equal(new TextDecoder().decode(decode(vector.envelope.payload)),vector.payload_canonical);
    assert.equal(vector.signed_ascii,`SDC-SIGNED-v1\n${vector.purpose}\n${pinned.kid}\n${vector.payload_canonical}`);assert.ok(!vector.signed_ascii.endsWith('\n'));
    assert.equal(await crypto.subtle.verify({name:'RSA-PSS',saltLength:32},key,decode(vector.envelope.signature),new TextEncoder().encode(vector.signed_ascii)),true);
    const wrong=`SDC-SIGNED-v1\n${vector.purpose}\n${pinned.kid}\n${vector.envelope.payload}`;
    assert.equal(await crypto.subtle.verify({name:'RSA-PSS',saltLength:32},key,decode(vector.envelope.signature),new TextEncoder().encode(wrong)),false);
  }
});
test('R4a signature purpose and payload type cannot cross authorize even with the same key',async()=>{
  await rejected(verifySupportEnvelope(envelope(),options({purpose:'execution-grant',expected:{}})));
  await rejected(verifySupportEnvelope({...envelope(),purpose:'execution-grant'},options({purpose:'execution-grant',expected:{}})));
  await rejected(verifySupportEnvelope(envelope(),options({purpose:'release'})));
});
test('R4a signed field mutation fails after recomputing the untrusted payload hash',async()=>{
  const op=operation();op.tenant='tenant-b';op.payload_hash=await hashPayload(op);
  await rejected(verifySupportEnvelope({...envelope(),payload:encode(canonical(op))},options({expected:{tenant:'tenant-b'}})));
  const sig=envelope().signature;await rejected(verifySupportEnvelope({...envelope(),signature:(sig[0]==='A'?'B':'A')+sig.slice(1)},options()));
});
test('R4a unknown algorithm kid envelope fields and duplicate outer JSON are rejected',async()=>{
  for(const change of [{alg:'RS256'},{kid:'unknown-key'},{kid:'bad\nkid'},{url:'https://synthetic.invalid/key'}])await rejected(verifySupportEnvelope({...envelope(),...change},options()));
  const text=JSON.stringify(envelope()).replace('"alg":"PS256"','"alg":"PS256","alg":"PS256"');await rejected(verifySupportEnvelope(text,options()));
});
test('R4a pins never fetch URLs or accept caller supplied discovery material',async t=>{
  const previous=globalThis.fetch;let calls=0;globalThis.fetch=async()=>{calls++;throw new Error('TEST_NETWORK_FORBIDDEN');};t.after(()=>{globalThis.fetch=previous;});
  await rejected(verifySupportEnvelope({...envelope(),kid:'unknown-key'},options()));
  await rejected(verifySupportEnvelope(envelope(),options({keys:[{...fixture.pinned_keys[0],url:'https://synthetic.invalid/key'}]})));
  await rejected(verifySupportEnvelope(envelope(),options({keys:JSON.stringify(fixture.pinned_keys)})));assert.equal(calls,0);
});
test('R4a noncanonical payload duplicate fields UTF8 and encoded padding are rejected',async()=>{
  for(const payload of [JSON.stringify(operation()),fixture.vectors[0].payload_canonical+'\n','\ufeff'+fixture.vectors[0].payload_canonical,fixture.vectors[0].payload_canonical.replace('"type":"diagnostics.read"','"type":"diagnostics.read","type":"diagnostics.read"')])await rejected(verifySupportEnvelope({...envelope(),payload:encode(payload)},options()));
  await rejected(verifySupportEnvelope({...envelope(),payload:encode(new Uint8Array([255]))},options()));
  await rejected(verifySupportEnvelope({...envelope(),payload:envelope().payload+'='},options()));
  await rejected(verifySupportEnvelope({...envelope(),signature:encode(new Uint8Array(383))},options()));
  await rejected(verifySupportEnvelope({...envelope(),payload:'a'.repeat(12000)},options()));
});
test('R4a pinned purpose key lifetime full payload coverage and duplicate kids are enforced',async()=>{
  const key=fixture.pinned_keys[0];
  for(const change of [{purposes:['execution-grant']},{not_before:fixture.now+1},{expires_at:operation().expires_at-1},{purposes:['operation','operation']}])await rejected(verifySupportEnvelope(envelope(),options({keys:[{...key,...change}]})));
  await rejected(verifySupportEnvelope(envelope(),options({keys:[key,key]})));
});
test('R4a verifier requires an explicit flat expected dictionary and exact scope hashes epochs',async()=>{
  for(const expected of [undefined,null,{tenant:'tenant-b'},{device_id:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'},{environment:'other'},{policy_epoch:2},{realm_epoch:'old-realm'},{payload_hash:'a'.repeat(64)},{params:{diagnostic_id:'runtime.status.v1'}},{unregistered:'value'}])await rejected(verifySupportEnvelope(envelope(),options({expected})));
  await verifySupportEnvelope(envelope(),options({expected:{}}));
});
test('R4a historical verification must opt in and never enables a future grant',async()=>{
  const now=fixture.pinned_keys[0].expires_at+1;
  await rejected(verifySupportEnvelope(envelope(),options({now})));
  const historical=await verifySupportEnvelope(envelope(),options({now,allowExpired:true}));assert.equal(historical.operation_id,operation().operation_id);
  await rejected(verifySupportEnvelope(envelope(),options({now:fixture.now-1,allowExpired:true})));
  await rejected(verifySupportEnvelope(envelope(),options({now,allowExpired:true,keys:[]})));
});
test('R4a internal signer accepts only typed operations and grants bound to the pinned key',async()=>{
  const material=await signingFixture();
  for(const [purpose,payload]of [['operation',operation()],['execution-grant',clone(fixture.vectors[1].payload)]]) {
    const signed=await signSupportPayload(payload,{...material,purpose});
    const verified=await verifySupportEnvelope(signed,options({purpose,keys:material.keys,expected:{payload_hash:payload.payload_hash}}));
    assert.equal(canonical(verified),canonical(payload));
  }
  await rejected(signSupportPayload({arbitrary:'bytes'},{...material,purpose:'operation'}));
  await rejected(signSupportPayload(operation(),{...material,purpose:'release'}));
  await rejected(signSupportPayload({...operation(),payload_hash:'0'.repeat(64)},{...material,purpose:'operation'}));
  await rejected(signSupportPayload(operation(),{...material,purpose:'operation',kid:fixture.pinned_keys[0].kid,keys:fixture.pinned_keys}));
});
test('R4a signer cannot sign expired records or accept a 2048 bit RSA pin',async()=>{
  const material=await signingFixture();await rejected(signSupportPayload(operation(),{...material,purpose:'operation',now:operation().expires_at}));
  const pair=await crypto.subtle.generateKey({name:'RSA-PSS',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
  const spki=encode(await crypto.subtle.exportKey('spki',pair.publicKey));
  await rejected(verifySupportEnvelope(envelope(),options({keys:[{...fixture.pinned_keys[0],spki}]})));
});
test('R4a PSS salt and SHA256 parameters reject otherwise well formed signatures',async()=>{
  const material=await signingFixture(),signed=await signSupportPayload(operation(),{...material,purpose:'operation'});
  const bytes=new TextEncoder().encode(`SDC-SIGNED-v1\noperation\n${material.kid}\n${canonical(operation())}`);
  const salt20=await crypto.subtle.sign({name:'RSA-PSS',saltLength:20},material.pair.privateKey,bytes);
  await rejected(verifySupportEnvelope({...signed,signature:encode(salt20)},options({keys:material.keys})));
  const hash384=await crypto.subtle.importKey('pkcs8',decode(material.privateKey),{name:'RSA-PSS',hash:'SHA-384'},false,['sign']);
  const badHash=await crypto.subtle.sign({name:'RSA-PSS',saltLength:32},hash384,bytes);
  await rejected(verifySupportEnvelope({...signed,signature:encode(badHash)},options({keys:material.keys})));
});
test('R4a async signer and verifier snapshot caller data before cryptographic awaits',async()=>{
  const material=await signingFixture(),op=operation(),promise=signSupportPayload(op,{...material,purpose:'operation'});op.tenant='tenant-b';
  const signed=await promise;assert.equal((await verifySupportEnvelope(signed,options({keys:material.keys}))).tenant,'tenant-a');
  const expected={tenant:'tenant-b'},verification=verifySupportEnvelope(signed,options({keys:material.keys,expected}));expected.tenant='tenant-a';await rejected(verification);
});

test('R4a signed device generation must match the independently retained local receipt',async()=>{
  assert.equal((await verifySupportEnvelope(envelope(),options({expected:{device_epoch:1}}))).device_epoch,1);
  await rejected(verifySupportEnvelope(envelope(),options({expected:{device_epoch:2}})));
});
