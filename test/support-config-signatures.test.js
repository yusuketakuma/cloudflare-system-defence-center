import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { canonical } from '../fleet/support/contracts.js';
import { CONFIG_EXPECTED_FIELDS, CONFIG_LIMITS, CONFIG_PURPOSES, hashConfigPayload } from '../fleet/support/config-wire.js';
import { signConfigPayload, verifyConfigEnvelope } from '../fleet/support/config-signatures.js';
import { verifySupportEnvelope } from '../fleet/support/signatures.js';
import { verifyRestartEnvelope } from '../fleet/support/restart-signatures.js';
import { verifyTransferEnvelope } from '../fleet/support/transfer-signatures.js';

const fixture=JSON.parse(readFileSync(new URL('../contracts/support/config-wire-vectors.json',import.meta.url),'utf8'));
const NOW=fixture.now,clone=structuredClone,encode=value=>Buffer.from(value).toString('base64url'),decode=value=>new Uint8Array(Buffer.from(value,'base64url'));
const purposes=['config-consent-preview','config-operation','config-execution-grant'];
const common=['audience','tenant','installation','device_id','environment','case_id','claim_id','key_id','realm_epoch','policy_epoch','device_epoch','case_epoch','local_consent_epoch','config_profile_id','base_revision','operation_id'];
const required={
  'config-consent-preview':common,
  'config-operation':[...common,'changes','effect_expires_at','intent_hash','approval_hash','preview_id','preview_payload_hash','local_change_receipt_id','local_change_receipt_hash'],
  'config-execution-grant':[...common,'changes','effect_expires_at','payload_hash','receipt_id','admission_id','owner_generation'],
};
const vectorNames={'config-consent-preview':'Consent preview','config-operation':'Operation','config-execution-grant':'Grant'};
const source=purpose=>fixture.positive.find(value=>value.name===vectorNames[purpose]);
const operation=()=>clone(source('config-operation').value);
// These fixture values stand for independently saved approval, operation and admission records, never decoded response data.
const expected=(purpose,payload=source(purpose).value)=>Object.fromEntries(required[purpose].map(key=>[key,clone(payload[key])]));
const rejected=(promise,message)=>assert.rejects(promise,error=>error.status===401&&/^SUPPORT_SIGNATURE_/.test(error.code),message);
const signedText=(purpose,kid,text)=>`SDC-SIGNED-v1\n${purpose}\n${kid}\n${text}`;
let runtimeMaterial,otherMaterial,smallMaterial;
async function material({bits=3072,other=false}={}) {
  const create=async()=>{
    // Cached, completely synthetic in-memory keys; no private bytes are persisted or printed.
    const pair=await crypto.subtle.generateKey({name:'RSA-PSS',modulusLength:bits,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
    const kid=`synthetic-config-${bits}${other?'-other':''}`,privateKey=encode(await crypto.subtle.exportKey('pkcs8',pair.privateKey));
    const keys=[{kid,purposes:[...purposes],spki:encode(await crypto.subtle.exportKey('spki',pair.publicKey)),not_before:NOW-1000,expires_at:NOW+86400000}];
    return {pair,kid,privateKey,keys,now:NOW};
  };
  if(bits===2048){smallMaterial??=create();return smallMaterial;}
  if(other){otherMaterial??=create();return otherMaterial;}
  runtimeMaterial??=create();return runtimeMaterial;
}
const sign=(payload,purpose,m,changes={})=>signConfigPayload(payload,{...m,purpose,...changes});
const options=(purpose,m,changes={})=>({purpose,keys:m.keys,now:NOW,expected:expected(purpose),...changes});
async function rawEnvelope(purpose,text,m,{saltLength=32,privateKey=m.pair.privateKey}={}) {
  const bytes=new TextEncoder().encode(signedText(purpose,m.kid,text));
  return {alg:'PS256',kid:m.kid,purpose,payload:encode(text),signature:encode(await crypto.subtle.sign({name:'RSA-PSS',saltLength},privateKey,bytes))};
}

test('R4c-2 public fixed config vectors verify with retained expected bindings and no private key material',async()=>{
  const gold=JSON.parse(readFileSync(new URL('../contracts/support/config-signature-vectors.json',import.meta.url),'utf8'));
  assert.deepEqual(gold.positive.map(value=>value.purpose).sort(),[...purposes].sort());
  assert.doesNotMatch(JSON.stringify(gold),/"(?:privateKey|private_key|pkcs8)"\s*:/i);
  for(const value of gold.positive) {
    const result=await verifyConfigEnvelope(value.envelope,{purpose:value.purpose,keys:gold.keys,now:gold.now,expected:clone(value.expected)});
    assert.equal(canonical(result),canonical(value.payload));
    for(const field of required[value.purpose])assert.ok(Object.hasOwn(value.expected,field),field);
  }
  for(const value of gold.negative)await assert.rejects(
    verifyConfigEnvelope(value.envelope,{purpose:value.purpose,keys:gold.keys,now:gold.now,expected:clone(value.expected)}),
    error=>error.status===401&&error.code===value.expected_error,value.name);
});

test('R4c-2 the three config purposes use exact CJSON framing RSA3072 e65537 SHA256 and salt32 without a final LF',async()=>{
  const m=await material();assert.deepEqual(CONFIG_PURPOSES,purposes);assert.deepEqual([...CONFIG_EXPECTED_FIELDS,'operation_id'],common);
  assert.equal(m.pair.publicKey.algorithm.modulusLength,3072);assert.deepEqual([...m.pair.publicKey.algorithm.publicExponent],[1,0,1]);
  for(const purpose of purposes) {
    const payload=clone(source(purpose).value),envelope=await sign(payload,purpose,m),text=canonical(payload);
    assert.equal(envelope.alg,'PS256');assert.equal(envelope.purpose,purpose);assert.equal(Buffer.from(envelope.payload,'base64url').toString('utf8'),text);
    assert.equal(canonical(await verifyConfigEnvelope(envelope,options(purpose,m))),text);
    const signed=new TextEncoder().encode(signedText(purpose,m.kid,text));
    assert.equal(await crypto.subtle.verify({name:'RSA-PSS',saltLength:32},m.pair.publicKey,decode(envelope.signature),signed),true);
    assert.equal(await crypto.subtle.verify({name:'RSA-PSS',saltLength:32},m.pair.publicKey,decode(envelope.signature),new TextEncoder().encode(signedText(purpose,m.kid,text)+'\n')),false);
  }
});

test('R4c-2 verification requires every independently retained binding including the approved change and live grant admission',async()=>{
  const m=await material();
  for(const purpose of purposes) {
    const envelope=await sign(source(purpose).value,purpose,m);
    for(const value of [undefined,null,{},[],JSON.stringify(expected(purpose))])await rejected(verifyConfigEnvelope(envelope,options(purpose,m,{expected:value})));
    for(const field of required[purpose]) {
      const missing=expected(purpose);delete missing[field];
      await rejected(verifyConfigEnvelope(envelope,options(purpose,m,{expected:missing})),field);
    }
  }
});

test('R4c-2 target epochs revisions approved lifetime receipt and alive-owner substitutions cannot reuse a valid signature',async()=>{
  const m=await material();
  for(const purpose of purposes) {
    const envelope=await sign(source(purpose).value,purpose,m),fixed=expected(purpose);
    for(const [field,value] of Object.entries(fixed)) {
      const wrong=Array.isArray(value)?[{...value[0],to:value[0].from}]:typeof value==='number'?value+1:field.includes('hash')?'0'.repeat(64):'synthetic-wrong-binding';
      await rejected(verifyConfigEnvelope(envelope,options(purpose,m,{expected:{...clone(fixed),[field]:wrong}})),field);
    }
    await rejected(verifyConfigEnvelope(envelope,options(purpose,m,{expected:{...fixed,unregistered:'synthetic'}})));
    assert.equal((await verifyConfigEnvelope(envelope,options(purpose,m,{expected:{...fixed,schema_version:source(purpose).value.schema_version}}))).operation_id,source(purpose).value.operation_id);
  }
});

test('R4c-2 signed payload tampering fails even if the attacker recomputes the public operation hash',async()=>{
  const m=await material(),payload=operation(),envelope=await sign(payload,'config-operation',m);
  const changed={...payload,changes:[{key:'poll_interval_seconds',from:30,to:60}]};changed.payload_hash=await hashConfigPayload(changed);
  await rejected(verifyConfigEnvelope({...envelope,payload:encode(canonical(changed))},options('config-operation',m,{expected:expected('config-operation',changed)})));
  const signature=envelope.signature;
  await rejected(verifyConfigEnvelope({...envelope,signature:(signature[0]==='A'?'B':'A')+signature.slice(1)},options('config-operation',m)));
});

test('R4c-2 config purposes and pins stay separate from one another and all earlier support families',async()=>{
  const m=await material(),pin=m.keys[0];
  for(const purpose of purposes) {
    const envelope=await sign(source(purpose).value,purpose,m);
    for(const other of purposes.filter(value=>value!==purpose)) {
      await rejected(verifyConfigEnvelope(envelope,options(other,m)));
      await rejected(verifyConfigEnvelope({...envelope,purpose:other},options(other,m)));
    }
    for(const verify of [verifySupportEnvelope,verifyRestartEnvelope,verifyTransferEnvelope])await rejected(verify(envelope,{purpose,keys:m.keys,now:NOW,expected:{}}));
  }
  for(const old of ['operation','restart-operation','transfer-request']) {
    await rejected(sign(operation(),old,m));
    await rejected(sign(operation(),'config-operation',m,{keys:[{...pin,purposes:[old]}]}));
    await rejected(sign(operation(),'config-operation',m,{keys:[{...pin,purposes:['config-operation',old]}]}));
  }
});

test('R4c-2 envelope fields cannot introduce another algorithm unknown kid or discovery URL',async()=>{
  const m=await material(),envelope=await sign(operation(),'config-operation',m);
  for(const change of [{alg:'RS256'},{kid:'unknown'},{kid:'bad\nkid'},{url:'https://synthetic.invalid/key'},{private_key:'synthetic-not-a-key'}])await rejected(verifyConfigEnvelope({...envelope,...change},options('config-operation',m)));
  await rejected(verifyConfigEnvelope(JSON.stringify(envelope).replace('{','{"alg":"PS256",'),options('config-operation',m)));
  await rejected(verifyConfigEnvelope(envelope,options('config-operation',m,{keys:[{...m.keys[0],url:'https://synthetic.invalid/key'}]})));
});

test('R4c-2 a valid PSS signature does not excuse noncanonical UTF8 duplicate fields BOM padding or oversized inputs',async()=>{
  const m=await material(),payload=operation(),text=canonical(payload),purpose='config-operation',envelope=await sign(payload,purpose,m);
  const unknown={...payload,unknown:'synthetic'};unknown.payload_hash=await hashConfigPayload(unknown);
  for(const raw of [JSON.stringify(payload,null,2),text+'\n','\ufeff'+text,text.replace('{','{"schema_version":"sdc.support.config-operation.v1",'),canonical(unknown)]) {
    await rejected(verifyConfigEnvelope(await rawEnvelope(purpose,raw,m),options(purpose,m)));
  }
  await rejected(verifyConfigEnvelope({...envelope,payload:encode(new Uint8Array([255]))},options(purpose,m)));
  await rejected(verifyConfigEnvelope({...envelope,payload:envelope.payload+'='},options(purpose,m)));
  await rejected(verifyConfigEnvelope({...envelope,payload:'a'.repeat(12000)},options(purpose,m)));
  await rejected(verifyConfigEnvelope({...envelope,signature:encode(new Uint8Array(383))},options(purpose,m)));
  await rejected(verifyConfigEnvelope(' '.repeat(16385),options(purpose,m)));await rejected(verifyConfigEnvelope(new Uint8Array([255]),options(purpose,m)));
});

test('R4c-2 pin uniqueness purpose registration and complete lifetime coverage are mandatory',async()=>{
  const m=await material(),pin=m.keys[0],payload=operation(),envelope=await sign(payload,'config-operation',m);
  for(const keys of [[],[pin,pin],[{...pin,purposes:[]}],[{...pin,purposes:['config-operation','config-operation']}],
    [{...pin,purposes:['config-operation','unknown']}],[pin,{...pin,kid:'other',purposes:['operation']}],
    [{...pin,kid:'other'}],[{...pin,spki:'invalid'}],[{...pin,not_before:payload.issued_at+1}],[{...pin,expires_at:payload.expires_at-1}],[{...pin,not_before:-0}]])await rejected(verifyConfigEnvelope(envelope,options('config-operation',m,{keys})));
  await rejected(verifyConfigEnvelope(envelope,options('config-operation',m,{keys:JSON.stringify(m.keys)})));
});

test('R4c-2 historical checks permit only elapsed expiry and still reject future time wrong scope malformed types and new signing',async()=>{
  const m=await material(),payload=operation(),envelope=await sign(payload,'config-operation',m),late=m.keys[0].expires_at+1;
  await rejected(verifyConfigEnvelope(envelope,options('config-operation',m,{now:late})));
  assert.equal((await verifyConfigEnvelope(envelope,options('config-operation',m,{now:late,allowExpired:true}))).operation_id,payload.operation_id);
  await rejected(verifyConfigEnvelope(envelope,options('config-operation',m,{now:payload.not_before-1,allowExpired:true})));
  await rejected(verifyConfigEnvelope(envelope,options('config-operation',m,{now:late,allowExpired:true,expected:{...expected('config-operation'),base_revision:payload.base_revision+1}})));
  await rejected(verifyConfigEnvelope({...envelope,alg:'RS256'},options('config-operation',m,{now:late,allowExpired:true})));
  await rejected(verifyConfigEnvelope(envelope,options('config-operation',m,{allowExpired:'true'})));
  await rejected(sign(payload,'config-operation',m,{now:late}));
});

test('R4c-2 RSA modulus exponent hash salt and pinned private-key matching cannot be weakened',async()=>{
  const m=await material(),small=await material({bits:2048}),other=await material({other:true}),payload=operation(),text=canonical(payload),purpose='config-operation';
  await rejected(sign(payload,purpose,small));await rejected(sign(payload,purpose,m,{privateKey:other.privateKey}));
  const smallEnvelope=await rawEnvelope(purpose,text,small);await rejected(verifyConfigEnvelope(smallEnvelope,options(purpose,small)));
  const jwk=await crypto.subtle.exportKey('jwk',m.pair.publicKey);jwk.e='Aw';
  const exponent3=await crypto.subtle.importKey('jwk',jwk,{name:'RSA-PSS',hash:'SHA-256'},true,['verify']);
  const envelope=await sign(payload,purpose,m),wrongExponent=[{...m.keys[0],spki:encode(await crypto.subtle.exportKey('spki',exponent3))}];
  await rejected(verifyConfigEnvelope(envelope,options(purpose,m,{keys:wrongExponent})));
  await rejected(verifyConfigEnvelope(await rawEnvelope(purpose,text,m,{saltLength:20}),options(purpose,m)));
  const sha384=await crypto.subtle.importKey('pkcs8',decode(m.privateKey),{name:'RSA-PSS',hash:'SHA-384'},false,['sign']);
  await rejected(verifyConfigEnvelope(await rawEnvelope(purpose,text,m,{privateKey:sha384}),options(purpose,m)));
});

test('R4c-2 signer refuses arbitrary data invalid hashes extended effect periods public-only keys and expired records',async()=>{
  const m=await material(),payload=operation(),purpose='config-operation';
  for(const value of [{arbitrary:'bytes'},{...payload,payload_hash:'0'.repeat(64)},{...payload,base_revision:null},{...payload,changes:[{key:'secret',from:60,to:30}]}])await rejected(sign(value,purpose,m));
  const extended={...payload,effect_expires_at:payload.issued_at+CONFIG_LIMITS.effect_max_ms+1};extended.payload_hash=await hashConfigPayload(extended);
  await rejected(sign(extended,purpose,m));
  await rejected(sign(payload,purpose,m,{privateKey:m.keys[0].spki}));await rejected(sign(payload,purpose,m,{privateKey:'invalid'}));
  await rejected(sign(payload,purpose,m,{now:payload.expires_at}));
});

test('R4c-2 signer and verifier snapshot nested approved changes before asynchronous work',async()=>{
  const m=await material(),payload=operation(),pending=sign(payload,'config-operation',m);payload.changes[0].to=60;
  const envelope=await pending;assert.equal((await verifyConfigEnvelope(envelope,options('config-operation',m))).changes[0].to,30);
  const retained=expected('config-operation');retained.changes[0].to=60;
  const checking=verifyConfigEnvelope(envelope,options('config-operation',m,{expected:retained}));retained.changes[0].to=30;
  await rejected(checking);
});
