import { HttpError, exactFields, strictJSON } from '../../src/security.js';
import { canonical } from './contracts.js';
import { validateRestartTypedPayload } from './restart-wire.js';

const encoder=new TextEncoder();
const purposes=['restart-operation','restart-execution-grant','restart-consent-preview'];
const requiredBindings=['tenant','installation','device_id','environment','case_id','audience','claim_id','key_id','realm_epoch','policy_epoch','device_epoch','case_epoch','local_consent_epoch','service_revision','params'];
const fail=(code='SUPPORT_SIGNATURE_INVALID')=>{throw new HttpError(401,code);};
const check=(ok,code)=>{if(!ok)fail(code);};
const keyID=kid=>typeof kid==='string'&&/^[A-Za-z0-9_-]{1,64}$/.test(kid);
const base64=bytes=>btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');
function decode(value,limit) {
  check(typeof value==='string'&&value.length<=Math.ceil(limit*4/3)&&/^[A-Za-z0-9_-]+$/.test(value));
  let bytes;
  try {bytes=Uint8Array.from(atob(value.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-value.length%4)%4)),c=>c.charCodeAt(0));}catch{fail();}
  check(bytes.byteLength<=limit&&base64(bytes)===value);return bytes;
}
function parse(value,limit) {
  if(typeof value==='string'||value instanceof Uint8Array) {
    check((typeof value==='string'?encoder.encode(value).length:value.byteLength)<=limit);
    try {value=strictJSON(typeof value==='string'?value:new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(value));}catch{fail();}
  }
  try {check(canonical(value).length<=limit);return strictJSON(canonical(value));}catch{fail();}
}
function checkedFields(value,names) {try{exactFields(value,names);}catch{fail();}}
function rsa(key,type) {
  const a=key.algorithm,e=a.publicExponent;
  check(key.type===type&&a.name==='RSA-PSS'&&a.hash?.name==='SHA-256'&&a.modulusLength===3072&&e?.length===3&&e[0]===1&&e[1]===0&&e[2]===1);
}
function pin(keys,kid,purpose,payload,now,allowExpired) {
  keys=parse(keys,16384);check(Array.isArray(keys)&&keys.length>0&&keys.length<=16);
  const seen=new Set();
  for(const key of keys) {
    checkedFields(key,['kid','purposes','spki','not_before','expires_at']);
    check(keyID(key.kid)&&!seen.has(key.kid));seen.add(key.kid);
    check(Array.isArray(key.purposes)&&key.purposes.length>0&&key.purposes.length<=3&&new Set(key.purposes).size===key.purposes.length&&key.purposes.every(p=>purposes.includes(p)));
    check(Number.isSafeInteger(key.not_before)&&key.not_before>=0&&Number.isSafeInteger(key.expires_at)&&key.expires_at>key.not_before);decode(key.spki,2048);
  }
  const selected=keys.find(key=>key.kid===kid);
  check(selected&&selected.purposes.includes(purpose),'SUPPORT_SIGNATURE_KEY_DENIED');
  check(selected.not_before<=payload.issued_at&&payload.expires_at<=selected.expires_at&&(allowExpired||now<selected.expires_at),'SUPPORT_SIGNATURE_KEY_DENIED');return selected;
}
async function publicKey(key) {
  let result;
  try {result=await crypto.subtle.importKey('spki',decode(key.spki,2048),{name:'RSA-PSS',hash:'SHA-256'},false,['verify']);}catch{fail('SUPPORT_SIGNATURE_KEY_DENIED');}
  rsa(result,'public');return result;
}
async function typed(purpose,payload,now,allowExpired=false) {
  try {return await validateRestartTypedPayload(purpose,payload,{now,allowExpired});}catch{fail();}
}
function expectedFields(expected,payload) {
  check(expected&&typeof expected==='object'&&!Array.isArray(expected),'SUPPORT_SIGNATURE_SCOPE_DENIED');
  check(requiredBindings.every(key=>Object.hasOwn(expected,key)),'SUPPORT_SIGNATURE_SCOPE_DENIED');
  checkedFields(expected.params,['service_id','expected_runtime_generation','effects_profile']);
  for(const [key,value]of Object.entries(expected))check(Object.hasOwn(payload,key)&&canonical(value)===canonical(payload[key]),'SUPPORT_SIGNATURE_SCOPE_DENIED');
}
const signingText=(purpose,kid,json)=>`SDC-SIGNED-v1\n${purpose}\n${kid}\n${json}`;

/** Typed internal signer only; the owner must authorize and durably commit its current CAS before releasing bytes. */
export async function signRestartPayload(payload,{purpose,kid,privateKey,keys,now=Date.now()}={}) {
  check(purposes.includes(purpose)&&keyID(kid)&&Array.isArray(keys));
  const fixed=parse(payload,8192),pinned=parse(keys,16384);await typed(purpose,fixed,now);
  const key=pin(pinned,kid,purpose,fixed,now,false),pub=await publicKey(key);
  let secret;
  try {secret=await crypto.subtle.importKey('pkcs8',decode(privateKey,8192),{name:'RSA-PSS',hash:'SHA-256'},false,['sign']);}catch{fail('SUPPORT_SIGNATURE_KEY_DENIED');}
  rsa(secret,'private');const json=canonical(fixed),bytes=encoder.encode(signingText(purpose,kid,json));let signature;
  try {signature=new Uint8Array(await crypto.subtle.sign({name:'RSA-PSS',saltLength:32},secret,bytes));}catch{fail();}
  check(signature.byteLength===384&&await crypto.subtle.verify({name:'RSA-PSS',saltLength:32},pub,signature,bytes),'SUPPORT_SIGNATURE_KEY_DENIED');
  return {alg:'PS256',kid,purpose,payload:base64(encoder.encode(json)),signature:base64(signature)};
}

/** No key discovery. All expected bindings come from independently retained local approval/registration. */
export async function verifyRestartEnvelope(envelope,{purpose,keys,now=Date.now(),expected,allowExpired=false}={}) {
  check(purposes.includes(purpose)&&typeof allowExpired==='boolean'&&Array.isArray(keys));
  check(expected&&typeof expected==='object'&&!Array.isArray(expected)&&!(expected instanceof Uint8Array),'SUPPORT_SIGNATURE_SCOPE_DENIED');
  const fixed=parse(envelope,16384),pinned=parse(keys,16384),bindings=parse(expected,8192);
  checkedFields(fixed,['alg','kid','purpose','payload','signature']);check(fixed.alg==='PS256'&&keyID(fixed.kid)&&fixed.purpose===purpose);
  let json;
  try {json=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(decode(fixed.payload,8192));}catch{fail();}
  const payload=parse(json,8192);check(canonical(payload)===json);await typed(purpose,payload,now,allowExpired);check(canonical(payload)===json);expectedFields(bindings,payload);
  const key=pin(pinned,fixed.kid,purpose,payload,now,allowExpired),pub=await publicKey(key),signature=decode(fixed.signature,384);check(signature.byteLength===384);
  let valid=false;
  try {valid=await crypto.subtle.verify({name:'RSA-PSS',saltLength:32},pub,signature,encoder.encode(signingText(purpose,fixed.kid,json)));}catch{fail();}
  check(valid);return payload;
}
