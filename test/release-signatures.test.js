import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { canonical } from '../fleet/support/contracts.js';
import { RELEASE_EXPECTED_FIELDS, RELEASE_LIMITS, hashReleaseTrust, hashReleaseCore, hashReleaseManifest } from '../fleet/releases/contracts.js';
import { releaseKeyFingerprint, verifyReleaseBootstrap, verifyReleaseRoot, verifyReleaseRootChain, verifyReleaseAttestation } from '../fleet/releases/signatures.js';
import { verifySupportEnvelope } from '../fleet/support/signatures.js';
import { verifyRestartEnvelope } from '../fleet/support/restart-signatures.js';
import { verifyTransferEnvelope } from '../fleet/support/transfer-signatures.js';
import { verifyConfigEnvelope } from '../fleet/support/config-signatures.js';

// Fixed public synthetic vectors. No key generation, signing key, actual root,
// product process, network or private directory is used by these tests.
const gold=JSON.parse(readFileSync(new URL('../contracts/releases/signature-vectors.json',import.meta.url),'utf8'));
const NOW=gold.now,clone=structuredClone,b64=s=>Buffer.from(s).toString('base64url');
const cjson=v=>v===null?'null':typeof v!=='object'?JSON.stringify(v):Array.isArray(v)?'['+v.map(cjson).join(',')+']':'{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+cjson(v[k])).join(',')+'}';
const hash=(prefix,v)=>createHash('sha256').update(prefix+cjson(v)).digest('hex');
const expected=()=>clone(gold.scope),trust=name=>clone(gold.trusts[name]),proof=name=>clone(gold.proofs[name]);
const scopeFor=name=>name.startsWith('maximum-')?clone(gold.maximum_scope):expected();
const clockFor=name=>name.startsWith('maximum-')?gold.maximum_now:NOW;
const rootOptions=(name,more={})=>({trusted:trust(name),expected:scopeFor(name),now:clockFor(name),...more});
const bootstrapOptions=(name='bootstrap',more={})=>({expectedTrustHash:hash('SDC-RELEASE-TRUST-v1\n',gold.trusts[name]),expected:scopeFor(name),now:clockFor(name),...more});
const attestationOptions=(name='rotated',more={})=>({trust:trust(name),expected:expected(),now:NOW,...more});
function invoke(row) {
  if(row.api==='bootstrap')return verifyReleaseBootstrap(proof(row.proof),bootstrapOptions(row.expected_trust??'bootstrap',{expectedTrustHash:row.expected_digest??hash('SDC-RELEASE-TRUST-v1\n',gold.trusts[row.expected_trust])}));
  if(row.api==='root')return verifyReleaseRoot(proof(row.proof),rootOptions(row.trusted));
  if(row.api==='chain')return verifyReleaseRootChain(row.proofs.map(proof),rootOptions(row.trusted));
  if(row.api==='attestation')return verifyReleaseAttestation(clone(gold.attestations[row.attestation].envelope),attestationOptions(row.trusted));
  throw new Error('UNREGISTERED_SYNTHETIC_VECTOR');
}
const refused=(promise,{code=null,status=401}={})=>assert.rejects(promise,error=>error.status===status&&(code===null?/^RELEASE_/.test(error.code):error.code===code));

test('R5 public gold contains only public key components and fixed legacy envelope fields',()=>{
  assert.equal(gold.schema_version,'sdc.release.signature-vectors.v1');
  assert.ok(Buffer.byteLength(JSON.stringify(gold))<=1048576);
  assert.doesNotMatch(JSON.stringify(gold),/"(?:privateKey|private_key|pkcs8|d|p|q|dp|dq|qi)"\s*:|BEGIN PRIVATE KEY/i);
  for(const k of gold.keys)assert.deepEqual(Object.keys(k.public_jwk).sort(),['e','kty','n']);
  for(const p of Object.values(gold.proofs))for(const e of p)assert.deepEqual(Object.keys(e).sort(),['alg','kid','payload','purpose','signature']);
});
for(const row of gold.positive)test('R5 positive: '+row.name,async()=>{
  const result=await invoke(row);assert.equal(canonical(result),canonical(gold.trusts[row.expected_trust]));
});
for(const row of gold.negative)test('R5 negative '+row.group+': '+row.name,async()=>{
  await refused(invoke(row),{status:row.expected_status,code:row.expected_error});
});
for(const name of ['bootstrap','multi-bootstrap','maximum-bootstrap'])test(`R5 external digest independently bootstraps ${name}`,async()=>{
  assert.equal(canonical(await verifyReleaseBootstrap(proof(name),bootstrapOptions(name))),canonical(gold.trusts[name]));
});
test('R5 key fingerprints equal independent SHA256 of normalized public JWK e kty n',async()=>{
  for(const key of gold.keys.filter(k=>!k.name.startsWith('invalid-'))){
    assert.equal(key.kid,hash('',key.public_jwk));assert.equal(await releaseKeyFingerprint(key.spki),key.kid);
  }
});
for(const name of ['invalid-rsa2048','invalid-exponent3'])test('R5 fingerprint rejects '+name,async()=>{
  await refused(releaseKeyFingerprint(gold.keys.find(k=>k.name===name).spki),{code:'RELEASE_SIGNATURE_KEY_DENIED'});
});
test('R5 fingerprint rejects padded malformed and non-SPKI encodings',async()=>{
  const key=gold.keys.find(k=>k.name==='root-a');
  for(const v of [key.spki+'=',key.spki.replace(/./,'!'),'AA','',null,{},new Uint8Array([1,2])])await refused(releaseKeyFingerprint(v),{code:'RELEASE_SIGNATURE_KEY_DENIED'});
});
test('R5 bootstrap rejects absent or wrong independent digest even with valid self-signatures',async()=>{
  for(const digest of [undefined,null,'',gold.trusts.bootstrap.root_keys[0].kid,'0'.repeat(64)])await refused(verifyReleaseBootstrap(proof('bootstrap'),bootstrapOptions('bootstrap',{expectedTrustHash:digest})),{code:'RELEASE_SIGNATURE_SCOPE_DENIED'});
});
for(const field of RELEASE_EXPECTED_FIELDS)test(`R5 expected ${field} is independent across bootstrap root and attestation`,async()=>{
  const wrong={...expected(),[field]:'different'};
  await refused(verifyReleaseBootstrap(proof('bootstrap'),bootstrapOptions('bootstrap',{expected:wrong})),{code:'RELEASE_SIGNATURE_SCOPE_DENIED'});
  await refused(verifyReleaseRoot(proof('rotated'),rootOptions('bootstrap',{expected:wrong})),{code:'RELEASE_SIGNATURE_SCOPE_DENIED'});
  await refused(verifyReleaseAttestation(clone(gold.attestations.current.envelope),attestationOptions('rotated',{expected:wrong})),{code:'RELEASE_SIGNATURE_SCOPE_DENIED'});
});
for(const api of ['bootstrap','root','attestation'])test(`R5 ${api} requires an exact four-field expected object`,async()=>{
  const good=expected(),extra={...good,authority:'self-declared'},missing={...good};delete missing.stream_id;
  for(const e of [undefined,null,{},[],JSON.stringify(good),new TextEncoder().encode(JSON.stringify(good)),extra,missing]){
    const promise=api==='bootstrap'?verifyReleaseBootstrap(proof('bootstrap'),bootstrapOptions('bootstrap',{expected:e})):api==='root'?verifyReleaseRoot(proof('rotated'),rootOptions('bootstrap',{expected:e})):verifyReleaseAttestation(clone(gold.attestations.current.envelope),attestationOptions('rotated',{expected:e}));
    await refused(promise);
  }
});
test('R5 invalid clocks never fall back to Date.now or zero',async()=>{
  for(const now of [undefined,null,-1,-0,1.5,Number.MAX_SAFE_INTEGER+1])await refused(verifyReleaseBootstrap(proof('bootstrap'),bootstrapOptions('bootstrap',{now})));
});
test('R5 duplicate PSS bytes are not a second identity and invalid extra votes do not count',()=>{
  const duplicate=gold.proofs['duplicate kid with distinct PSS bytes'];
  assert.equal(duplicate[0].kid,duplicate[1].kid);assert.notEqual(duplicate[0].signature,duplicate[1].signature);
  assert.equal(gold.proofs['invalid-extra-vote'].length,5);
});
test('R5 all envelopes in one proof must encode exactly the same payload',async()=>{
  const mixed=proof('bootstrap');mixed[1]=proof('overlap')[1];
  await refused(verifyReleaseBootstrap(mixed,bootstrapOptions()));
});
test('R5 root proof order does not create identities or change the adopted payload',async()=>{
  assert.equal(canonical(await verifyReleaseRoot(proof('rotated').reverse(),rootOptions('bootstrap'))),canonical(gold.trusts.rotated));
});
test('R5 unknown alg purpose fields and malformed base64 never reach threshold counting',async()=>{
  for(const replacement of [{alg:'RS256'},{purpose:'operation'},{kid:'alias'},{payload:'AA='},{signature:'AA'},{unregistered:true}]){
    const p=proof('bootstrap');Object.assign(p[0],replacement);await refused(verifyReleaseBootstrap(p,bootstrapOptions()));
  }
});
test('R5 public recomputed trust digest cannot repair tampered signed payload bytes',async()=>{
  const p=proof('bootstrap'),t=trust('bootstrap');t.policy.plan_ttl_ms--;
  for(const e of p)e.payload=b64(canonical(t));
  await refused(verifyReleaseBootstrap(p,bootstrapOptions('bootstrap',{expectedTrustHash:hash('SDC-RELEASE-TRUST-v1\n',t)})),{code:'RELEASE_SIGNATURE_THRESHOLD_DENIED'});
});
test('R5 root proof uses a bounded metadata limit without increasing common16KiB CJSON',async()=>{
  const p=proof('maximum-rotation'),m=gold.measurements;
  assert.equal(p.length,6);assert.equal(Buffer.byteLength(JSON.stringify(p)),m.maximum_proof_bytes);
  assert.ok(m.maximum_proof_bytes>16384&&m.maximum_proof_bytes<=RELEASE_LIMITS.root_proof_bytes);
  assert.ok(m.maximum_payload_bytes<=RELEASE_LIMITS.payload_bytes&&m.maximum_envelope_bytes<=RELEASE_LIMITS.envelope_bytes);
  assert.throws(()=>canonical(p));
  assert.equal((await verifyReleaseRoot(p,rootOptions('maximum-bootstrap'))).root_version,gold.trusts['maximum-rotation'].root_version);
});
test('R5 proof payload envelope and count overflow are rejected before adoption',async()=>{
  await refused(verifyReleaseBootstrap(' '.repeat(RELEASE_LIMITS.root_proof_bytes)+JSON.stringify(proof('bootstrap')),bootstrapOptions()));
  await refused(verifyReleaseBootstrap([...proof('bootstrap'),...proof('bootstrap'),...proof('bootstrap'),...proof('bootstrap')],bootstrapOptions()));
  const oversized=proof('bootstrap');oversized[0].payload=b64('x'.repeat(RELEASE_LIMITS.payload_bytes+1));await refused(verifyReleaseBootstrap(oversized,bootstrapOptions()));
  const envelope=proof('bootstrap');envelope[0].extra='x'.repeat(RELEASE_LIMITS.envelope_bytes);await refused(verifyReleaseBootstrap(envelope,bootstrapOptions()));
  await refused(verifyReleaseBootstrap(proof('bootstrap').slice(0,1),bootstrapOptions()));
});
test('R5 bounded chain rejects step33 including a duplicate final replay',async()=>{
  assert.equal(gold.measurements.maximum_chain_kind,'32-step bound including known replays');assert.equal(gold.measurements.performance_acceptance,false);
  const row=gold.positive.find(r=>r.proofs?.length===32),chain=row.proofs.map(proof);chain.push(clone(chain.at(-1)));
  await refused(verifyReleaseRootChain(chain,rootOptions('bootstrap')));
});
test('R5 raw proof rejects BOM duplicate keys trailing data and invalid UTF8',async()=>{
  const p=proof('bootstrap'),raw=JSON.stringify(p),duplicate=raw.replace('"alg":"PS256"','"alg":"PS256","alg":"PS256"');
  for(const v of ['\ufeff'+raw,duplicate,raw+'{}',new Uint8Array([0xc3,0x28])])await refused(verifyReleaseBootstrap(v,bootstrapOptions()));
  assert.equal((await verifyReleaseBootstrap(new TextEncoder().encode(raw),bootstrapOptions())).root_version,1);
});
test('R5 object snapshots reject accessors symbols sparse arrays and extra properties without invoking getters',async()=>{
  let touched=0;const p=proof('bootstrap'),e=p[0];Object.defineProperty(p,'0',{get(){touched++;return e;},enumerable:true});
  await refused(verifyReleaseBootstrap(p,bootstrapOptions()));assert.equal(touched,0);
  const accessed=proof('bootstrap');Object.defineProperty(accessed[0],'payload',{get(){touched++;return '';},enumerable:true});await refused(verifyReleaseBootstrap(accessed,bootstrapOptions()));assert.equal(touched,0);
  const sparse=proof('bootstrap');delete sparse[0];await refused(verifyReleaseBootstrap(sparse,bootstrapOptions()));
  const extra=proof('bootstrap');extra.foo=true;await refused(verifyReleaseBootstrap(extra,bootstrapOptions()));
  const symbolic=proof('bootstrap');symbolic[Symbol('synthetic')]=true;await refused(verifyReleaseBootstrap(symbolic,bootstrapOptions()));
});
test('R5 bootstrap snapshots proof and independent expected bindings before first await',async()=>{
  const p=proof('bootstrap'),e=expected(),original=clone(gold.trusts.bootstrap),promise=verifyReleaseBootstrap(p,bootstrapOptions('bootstrap',{expected:e}));
  p[0].payload='bad';e.product='different';assert.equal(canonical(await promise),canonical(original));
});
test('R5 chain snapshots future proofs trusted keyring and expected scope before first await',async()=>{
  const chain=[proof('expired-intermediate'),proof('fresh-after-expired')],trusted=trust('expired-bootstrap'),e=expected();
  const promise=verifyReleaseRootChain(chain,{trusted,expected:e,now:NOW});chain[1][0].payload='bad';trusted.root_keys[0].spki='bad';e.stream_id='different';
  assert.equal(canonical(await promise),canonical(gold.trusts['fresh-after-expired']));
});
test('R5 release attestations authenticate immutable Core and separate freshness identity',async()=>{
  const first=gold.attestations.current,next=gold.attestations.refreshed;
  assert.equal(first.value.core.artifact.format,'git-bundle-v2');assert.equal(first.value.core.artifact.object_format,'sha1');
  for(const record of [first,next]){
    const result=await verifyReleaseAttestation(clone(record.envelope),attestationOptions());
    assert.equal(canonical(result),canonical(record.value));assert.equal(await hashReleaseCore(result.core),record.release_id);assert.equal(await hashReleaseManifest(result),record.manifest_digest);
  }
  assert.equal(first.release_id,next.release_id);assert.notEqual(first.manifest_digest,next.manifest_digest);
});
test('R5 changed Core cannot pass under an old signature even with a recomputed release_id',async()=>{
  const e=clone(gold.attestations.current.envelope),a=clone(gold.attestations.current.value);a.core.lock_sha256='d'.repeat(64);a.release_id=hash('SDC-RELEASE-CORE-v1\n',a.core);e.payload=b64(canonical(a));
  await refused(verifyReleaseAttestation(e,attestationOptions()));
});
test('R5 recovery uses the new epoch and currently authorized replacement release key',async()=>{
  const record=gold.attestations['after-recovery'];
  assert.equal(canonical(await verifyReleaseAttestation(clone(record.envelope),attestationOptions('recovery'))),canonical(record.value));
  assert.equal(record.value.metadata_epoch,gold.trusts.recovery.metadata_epoch);
});
test('R5 expired Trust cannot authorize an otherwise fresh release attestation',async()=>{
  await refused(verifyReleaseAttestation(clone(gold.attestations.current.envelope),attestationOptions('expired-intermediate')),{code:'RELEASE_SIGNATURE_KEY_DENIED'});
});
test('R5 attestation snapshots envelope current trust and expected bindings before first await',async()=>{
  const e=clone(gold.attestations.current.envelope),t=trust('rotated'),bindings=expected(),promise=verifyReleaseAttestation(e,{trust:t,expected:bindings,now:NOW});
  e.payload='bad';t.release_keys[0].spki='bad';bindings.environment='different';
  assert.equal(canonical(await promise),canonical(gold.attestations.current.value));
});
test('R5 returned Trust and Attestation do not alias retained caller records',async()=>{
  const retained=trust('bootstrap'),result=await verifyReleaseRoot(proof('overlap'),{trusted:retained,expected:expected(),now:NOW});result.root_keys[0].spki='changed';assert.equal(retained.root_keys[0].spki,gold.trusts.bootstrap.root_keys[0].spki);
  const current=trust('rotated'),a=await verifyReleaseAttestation(clone(gold.attestations.current.envelope),{trust:current,expected:expected(),now:NOW});a.core.commit='changed';assert.equal(current.release_keys[0].spki,gold.trusts.rotated.release_keys[0].spki);assert.equal(gold.attestations.current.value.core.commit,'a'.repeat(40));
});
test('R5 purposes stay disjoint from root attestations and all older support families',async()=>{
  const e=clone(gold.attestations.current.envelope);e.purpose='release-root';await refused(verifyReleaseAttestation(e,attestationOptions()));
  const root=proof('bootstrap');root[0].purpose='release-attestation';await refused(verifyReleaseBootstrap(root,bootstrapOptions()));
  for(const verify of [verifySupportEnvelope,verifyRestartEnvelope,verifyTransferEnvelope,verifyConfigEnvelope])await assert.rejects(verify(clone(gold.attestations.current.envelope),{purpose:'release-attestation',keys:[],expected:expected(),now:NOW}),error=>error.status===401);
});
test('R5 trust identity uses the frozen domain prefix rather than envelope randomness',async()=>{
  assert.equal(await hashReleaseTrust(gold.trusts.bootstrap),hash('SDC-RELEASE-TRUST-v1\n',gold.trusts.bootstrap));
  assert.notEqual(await hashReleaseTrust(gold.trusts.bootstrap),hash('',gold.trusts.bootstrap));
});
