import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { signTransferPayload, verifyTransferEnvelope } from '../fleet/support/transfer-signatures.js';
import { verifyRestartEnvelope } from '../fleet/support/restart-signatures.js';
import { hashTransferRequest, TRANSFER_EXPECTED_FIELDS } from '../fleet/support/transfer-wire.js';

// Synthetic keys generated per run; never a deployed key.
const fixture=JSON.parse(readFileSync(new URL('../contracts/support/transfer-api-vectors.json',import.meta.url),'utf8'));
const NOW=fixture.now,base64=v=>Buffer.from(v).toString('base64url');
const keys=crypto.subtle.generateKey({name:'RSA-PSS',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']).then(async pair=>({
  privateKey:base64(await crypto.subtle.exportKey('pkcs8',pair.privateKey)),spki:base64(await crypto.subtle.exportKey('spki',pair.publicKey))}));
const pin=(k,purposes=['transfer-request','transfer-delivery'],kid='synthetic-transfer')=>[{kid,purposes,spki:k.spki,not_before:NOW-1000,expires_at:NOW+86400000}];
const request=fixture.positive.find(v=>v.name==='Transfer request').value,delivery=fixture.positive.find(v=>v.name==='Transfer delivery').value;
const expected=p=>Object.fromEntries([...TRANSFER_EXPECTED_FIELDS,'transfer_id','direction'].map(k=>[k,p[k]]));
const decode=e=>JSON.parse(Buffer.from(e.payload,'base64url').toString('utf8'));
const sign=async(payload,purpose,k,pins=pin(k))=>signTransferPayload(payload,{purpose,kid:'synthetic-transfer',privateKey:k.privateKey,keys:pins,now:NOW});

test('R4c transfer request and delivery sign and verify only under their own purpose and full expected bindings',async()=>{
  const k=await keys;
  for(const [payload,purpose] of [[request,'transfer-request'],[delivery,'transfer-delivery']]) {
    const envelope=await sign(payload,purpose,k);assert.equal(envelope.alg,'PS256');assert.equal(envelope.purpose,purpose);
    assert.deepEqual({...await verifyTransferEnvelope(envelope,{purpose,keys:pin(k),now:NOW,expected:expected(payload)})},decode(envelope));
    const other=purpose==='transfer-request'?'transfer-delivery':'transfer-request';
    await assert.rejects(verifyTransferEnvelope({...envelope,purpose:other},{purpose:other,keys:pin(k),now:NOW,expected:expected(payload)}));
    for(const key of ['tenant','device_id','case_id','claim_id','key_id','realm_epoch','device_epoch','local_consent_epoch','transfer_id','direction'])
      await assert.rejects(verifyTransferEnvelope(envelope,{purpose,keys:pin(k),now:NOW,expected:{...expected(payload),[key]:typeof payload[key]==='number'?payload[key]+1:'00000000-0000-4000-8000-0000000000ff'}}),key);
    const missing=expected(payload);delete missing.claim_id;
    await assert.rejects(verifyTransferEnvelope(envelope,{purpose,keys:pin(k),now:NOW,expected:missing}));
  }
});

test('R4c keys are closed to the transfer family; R4a/R4b purposes and tampered or expired envelopes are refused',async()=>{
  const k=await keys;
  await assert.rejects(sign(request,'transfer-request',k,pin(k,['restart-operation'])));
  await assert.rejects(sign(request,'transfer-request',k,pin(k,['operation','transfer-request'])));
  await assert.rejects(sign(request,'restart-operation',k));
  const envelope=await sign(request,'transfer-request',k);
  await assert.rejects(verifyRestartEnvelope({...envelope,purpose:'restart-operation'},{purpose:'restart-operation',keys:pin(k,['restart-operation']),now:NOW,expected:{}}));
  const changed={...request,max_bytes:4096};changed.request_hash=await hashTransferRequest(changed);
  await assert.rejects(verifyTransferEnvelope({...envelope,payload:base64(JSON.stringify(changed))},{purpose:'transfer-request',keys:pin(k),now:NOW,expected:expected(request)}));
  await assert.rejects(verifyTransferEnvelope(envelope,{purpose:'transfer-request',keys:pin(k),now:request.expires_at,expected:expected(request)}));
  const late=[{...pin(k)[0],expires_at:request.expires_at-1}];
  await assert.rejects(verifyTransferEnvelope(envelope,{purpose:'transfer-request',keys:late,now:NOW,expected:expected(request)}));
  await assert.rejects(sign({...request,request_hash:'0'.repeat(64)},'transfer-request',k));
});
