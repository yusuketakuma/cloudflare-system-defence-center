import { HttpError, exactFields, strictJSON, digest } from '../../src/security.js';
import { canonical } from '../support/contracts.js';
import { RELEASE_LIMITS, RELEASE_EXPECTED_FIELDS, validateReleaseTrust, validateReleaseAttestation, hashReleaseTrust } from './contracts.js';

// Verification only. The caller owns authentic bootstrap, current authority and durable adoption; no signing secret belongs here.
const encoder=new TextEncoder(),ROOT='release-root',ATTESTATION='release-attestation';
const fail=(code='RELEASE_SIGNATURE_INVALID',status=401)=>{throw new HttpError(status,code);};
const check=(ok,code,status)=>{if(!ok)fail(code,status);};
// Options objects are caller-owned too: null or a non-object is an invalid contract input, never a TypeError.
const opts=v=>{check(v===undefined||(v!==null&&typeof v==='object'&&!Array.isArray(v)));return v??{};};
const conflict=ok=>check(ok,'RELEASE_TRUST_CONFLICT',409);
const hex=value=>typeof value==='string'&&/^[0-9a-f]{64}$/.test(value);
const base64=raw=>btoa(String.fromCharCode(...raw)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');
function decode(value,limit) {
  check(typeof value==='string'&&value.length<=Math.ceil(limit*4/3)&&/^[A-Za-z0-9_-]+$/.test(value));
  let raw;
  try {raw=Uint8Array.from(atob(value.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-value.length%4)%4)),c=>c.charCodeAt(0));}catch{fail();}
  check(raw.length<=limit&&base64(raw)===value);return raw;
}
function jsonInput(value,limit) {
  if(typeof value==='string'||value instanceof Uint8Array) {
    check((typeof value==='string'?encoder.encode(value).length:value.length)<=limit);
    try {
      const text=typeof value==='string'?value:new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(value);
      check(!text.startsWith('\ufeff'));return strictJSON(text);
    }catch{fail();}
  }
  return value;
}
function snapshot(value,limit) {
  try {value=jsonInput(value,limit);const json=canonical(value);check(json.length<=limit);return strictJSON(json);}catch{fail();}
}
function fields(value,keys,code) {try{exactFields(value,keys);}catch{fail(code);}}
function array(value,min,max) {
  check(Array.isArray(value)&&Object.getPrototypeOf(value)===Array.prototype&&Object.getOwnPropertySymbols(value).length===0);
  const descriptors=Object.getOwnPropertyDescriptors(value),length=descriptors.length?.value;
  check(Number.isSafeInteger(length)&&length>=min&&length<=max&&Object.keys(descriptors).length===length+1);
  const result=[];
  for(let i=0;i<length;i++){const item=descriptors[String(i)];check(item&&Object.hasOwn(item,'value')&&item.enumerable);result.push(item.value);}
  return result;
}
function context(value) {
  check(value!==null&&typeof value==='object'&&!Array.isArray(value)&&!(value instanceof Uint8Array),'RELEASE_SIGNATURE_SCOPE_DENIED');
  const v=snapshot(value,8192);fields(v,RELEASE_EXPECTED_FIELDS,'RELEASE_SIGNATURE_SCOPE_DENIED');
  check(RELEASE_EXPECTED_FIELDS.every(key=>typeof v[key]==='string'),'RELEASE_SIGNATURE_SCOPE_DENIED');return v;
}
function scope(value,expected) {
  check(RELEASE_EXPECTED_FIELDS.every(key=>value[key]===expected[key]),'RELEASE_SIGNATURE_SCOPE_DENIED');
}
function clock(now) {check(Number.isSafeInteger(now)&&now>=0&&!Object.is(now,-0));return now;}
function trust(value,now,allowExpired=false) {
  try {return validateReleaseTrust(value,{now,allowExpired});}catch{fail('RELEASE_SIGNATURE_KEY_DENIED');}
}
function unpack(value,purpose) {
  const envelope=snapshot(value,RELEASE_LIMITS.envelope_bytes);
  fields(envelope,['alg','kid','purpose','payload','signature']);
  check(envelope.alg==='PS256'&&hex(envelope.kid)&&envelope.purpose===purpose);
  const raw=decode(envelope.payload,RELEASE_LIMITS.payload_bytes);let json;
  try {json=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw);}catch{fail();}
  const payload=snapshot(json,RELEASE_LIMITS.payload_bytes);check(payload!==null&&typeof payload==='object'&&!Array.isArray(payload)&&canonical(payload)===json);
  const signature=decode(envelope.signature,384);check(signature.length===384);
  return {envelope,payload,json,signature};
}
function proof(value) {
  value=jsonInput(value,RELEASE_LIMITS.root_proof_bytes);
  const entries=array(value,2,6).map(envelope=>unpack(envelope,ROOT)),kids=new Set();
  let size=2;
  for(const entry of entries) {
    size+=canonical(entry.envelope).length+1;
    check(!kids.has(entry.envelope.kid)&&entry.envelope.payload===entries[0].envelope.payload);kids.add(entry.envelope.kid);
  }
  check(size-1<=RELEASE_LIMITS.root_proof_bytes);return entries;
}
async function publicKey(spki) {
  let key,jwk;
  try {
    key=await crypto.subtle.importKey('spki',decode(spki,2048),{name:'RSA-PSS',hash:'SHA-256'},true,['verify']);
    const a=key.algorithm,e=a.publicExponent;
    check(key.type==='public'&&a.name==='RSA-PSS'&&a.hash?.name==='SHA-256'&&a.modulusLength===3072&&e?.length===3&&e[0]===1&&e[1]===0&&e[2]===1,'RELEASE_SIGNATURE_KEY_DENIED');
    jwk=await crypto.subtle.exportKey('jwk',key);
    check(jwk.kty==='RSA'&&jwk.e==='AQAB'&&typeof jwk.n==='string','RELEASE_SIGNATURE_KEY_DENIED');
  }catch{fail('RELEASE_SIGNATURE_KEY_DENIED');}
  return {key,n:jwk.n,kid:await digest(canonical({e:jwk.e,kty:jwk.kty,n:jwk.n}))};
}
export async function releaseKeyFingerprint(spki) {return (await publicKey(spki)).kid;}
async function keyring(value) {
  const roots=new Map(),releases=new Map(),moduli=new Set();
  for(const [records,map] of [[value.root_keys,roots],[value.release_keys,releases]])for(const record of records) {
    const parsed=await publicKey(record.spki);
    check(parsed.kid===record.kid&&!roots.has(record.kid)&&!releases.has(record.kid)&&!moduli.has(parsed.n),'RELEASE_SIGNATURE_KEY_DENIED');
    moduli.add(parsed.n);map.set(record.kid,{...parsed,record});
  }
  return {roots,releases};
}
async function valid(entry,key) {
  const text=`SDC-SIGNED-v1\n${entry.envelope.purpose}\n${entry.envelope.kid}\n${entry.json}`;
  try {return await crypto.subtle.verify({name:'RSA-PSS',saltLength:32},key,entry.signature,encoder.encode(text));}catch{return false;}
}
async function votes(entries,allowed,{retired=[]}={}) {
  const result=new Set();
  for(const entry of entries) {
    const kid=entry.envelope.kid,key=allowed.get(kid);
    check(key||retired.includes(kid),'RELEASE_SIGNATURE_KEY_DENIED');
    if(key&&await valid(entry,key.key))result.add(kid);
  }
  return result;
}
function monotonic(previous,candidate) {
  const newRoots=new Set(candidate.root_keys.map(k=>k.kid)),newReleases=new Set(candidate.release_keys.map(k=>k.kid));
  conflict(previous.retired_root_kids.every(k=>candidate.retired_root_kids.includes(k))&&previous.revoked_release_kids.every(k=>candidate.revoked_release_kids.includes(k)));
  conflict(previous.root_keys.every(k=>newRoots.has(k.kid)||candidate.retired_root_kids.includes(k.kid)));
  conflict(previous.release_keys.every(k=>newReleases.has(k.kid)||candidate.revoked_release_kids.includes(k.kid)));
  const oldRootIds=new Set([...previous.root_keys.map(k=>k.kid),...previous.retired_root_kids]);
  const oldReleaseIds=new Set([...previous.release_keys.map(k=>k.kid),...previous.revoked_release_kids]);
  conflict(candidate.root_keys.every(k=>!oldReleaseIds.has(k.kid))&&candidate.release_keys.every(k=>!oldRootIds.has(k.kid)));
  if(candidate.recovery===null)conflict(candidate.metadata_epoch===previous.metadata_epoch);
  else {
    const r=candidate.recovery,oldKeys=new Set(previous.release_keys.map(k=>k.kid));
    conflict(candidate.metadata_epoch===previous.metadata_epoch+1&&Number.isSafeInteger(candidate.metadata_epoch)&&r.previous_epoch===previous.metadata_epoch&&r.new_epoch===candidate.metadata_epoch);
    conflict(r.affected_release_kids.every(k=>oldKeys.has(k)&&candidate.revoked_release_kids.includes(k)&&!newReleases.has(k)));
  }
}
async function advance(entries,current,currentKeys,expected,now,intermediate) {
  const candidate=trust(entries[0].payload,now,intermediate);scope(candidate,expected);
  const currentHash=await hashReleaseTrust(current),candidateHash=await hashReleaseTrust(candidate);
  if(candidate.root_version===current.root_version) {
    conflict(candidateHash===currentHash);
    // A saved transition may include retired signers; only two still-authorized current keys can validate this no-op.
    const counted=await votes(entries,currentKeys.roots,{retired:current.retired_root_kids});check(counted.size>=2,'RELEASE_SIGNATURE_THRESHOLD_DENIED');
    return {value:current,keys:currentKeys};
  }
  conflict(Number.isSafeInteger(current.root_version+1)&&candidate.root_version===current.root_version+1&&candidate.previous_trust_digest===currentHash&&candidate.issued_at>=current.issued_at);
  monotonic(current,candidate);const nextKeys=await keyring(candidate),allowed=new Map(currentKeys.roots);
  for(const [kid,key] of nextKeys.roots){const prior=allowed.get(kid);check(!prior||prior.n===key.n,'RELEASE_SIGNATURE_KEY_DENIED');allowed.set(kid,key);}
  const counted=await votes(entries,allowed);
  check([...currentKeys.roots.keys()].filter(k=>counted.has(k)).length>=2&&[...nextKeys.roots.keys()].filter(k=>counted.has(k)).length>=2,'RELEASE_SIGNATURE_THRESHOLD_DENIED');
  return {value:candidate,keys:nextKeys};
}
/** The independent expected digest is mandatory; self-signatures are never a bootstrap trust source. */
export async function verifyReleaseBootstrap(value,options) {
  const{expectedTrustHash,expected,now}=opts(options);
  const time=clock(now),bindings=context(expected),entries=proof(value),payload=trust(entries[0].payload,time);
  check(hex(expectedTrustHash),'RELEASE_SIGNATURE_SCOPE_DENIED');scope(payload,bindings);
  check(await hashReleaseTrust(payload)===expectedTrustHash,'RELEASE_SIGNATURE_SCOPE_DENIED');
  const keys=await keyring(payload),counted=await votes(entries,keys.roots,{retired:payload.retired_root_kids});
  check(counted.size>=2,'RELEASE_SIGNATURE_THRESHOLD_DENIED');return payload;
}
/** Expired intermediates are usable only inside this bounded sequence; the returned final Trust must be current. */
export async function verifyReleaseRootChain(values,options) {
  const{trusted,expected,now}=opts(options);
  const time=clock(now),bindings=context(expected),initial=snapshot(trusted,RELEASE_LIMITS.payload_bytes);
  const chain=array(values,1,RELEASE_LIMITS.root_steps).map(value=>proof(value));
  let current=trust(initial,time,true);scope(current,bindings);let keys=await keyring(current);
  for(let i=0;i<chain.length;i++){const next=await advance(chain[i],current,keys,bindings,time,i<chain.length-1);current=next.value;keys=next.keys;}
  return trust(current,time);
}
export async function verifyReleaseRoot(value,options={}) {return verifyReleaseRootChain([value],options);}
/** Scope, epoch and currently authorized release key are independent inputs, not discovered from this envelope. */
export async function verifyReleaseAttestation(value,options) {
  const{trust:trusted,expected,now}=opts(options);
  const time=clock(now),bindings=context(expected),current=snapshot(trusted,RELEASE_LIMITS.payload_bytes),entry=unpack(value,ATTESTATION);
  const authority=trust(current,time);scope(authority,bindings);scope(entry.payload,bindings);
  let payload;
  try {payload=await validateReleaseAttestation(entry.payload,{now:time,trust:authority});}catch{fail();}
  const keys=await keyring(authority),key=keys.releases.get(entry.envelope.kid);
  check(key&&!authority.revoked_release_kids.includes(entry.envelope.kid),'RELEASE_SIGNATURE_KEY_DENIED');
  check(key.record.not_before<=payload.issued_at&&payload.expires_at<=key.record.expires_at&&key.record.not_before<=time&&time<key.record.expires_at,'RELEASE_SIGNATURE_KEY_DENIED');
  check(await valid(entry,key.key));return payload;
}
