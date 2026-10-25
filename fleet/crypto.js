import { HttpError, digest, hex } from '../src/security.js';
import { credentialRealmGuard } from './tenancy.js';
const encode = new TextEncoder();
export const bytes = text => Uint8Array.from(text.match(/../g), b => Number.parseInt(b,16));
export const randomHex = n => hex(crypto.getRandomValues(new Uint8Array(n)));
export const uuid = value => typeof value==='string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
export const keyFormat = value => typeof value==='string' && /^[0-9a-f]{64}$/.test(value);
export const version = value => value===null || typeof value==='string' && /^\d{1,3}\.\d{1,3}(?:\.\d{1,3})?(?:[-+][a-zA-Z0-9.]{1,24})?$/.test(value);
export function scope(env) {
  if (!/^[a-z0-9_-]{1,32}$/.test(env.ENVIRONMENT??'') || !/^[a-zA-Z0-9:_-]{1,100}$/.test(env.AUDIENCE??'') || !env.FLEET_DB)
    throw new HttpError(503,'CONFIG_UNAVAILABLE');
  return {tenant:'self',installation:'self',environment:env.ENVIRONMENT};
}
const aad = (s,device,key) => encode.encode(JSON.stringify([s.tenant,device,key,s.environment]));
export async function encryptKey(env,s,device,key,secret) {
  if (!keyFormat(env.FLEET_KEK) || !/^[a-zA-Z0-9_-]{1,32}$/.test(env.KEK_ID??'')) throw new HttpError(503,'KEY_UNAVAILABLE');
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const k=await crypto.subtle.importKey('raw',bytes(env.FLEET_KEK),'AES-GCM',false,['encrypt']);
  const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad(s,device,key)},k,bytes(secret));
  return hex(iv)+hex(cipher);
}
export async function decryptKey(env,s,row) {
  if (!keyFormat(env.FLEET_KEK) || row.kek_id!==env.KEK_ID || !/^[0-9a-f]{120}$/.test(row.ciphertext)) throw new HttpError(503,'KEY_UNAVAILABLE');
  try {
    const k=await crypto.subtle.importKey('raw',bytes(env.FLEET_KEK),'AES-GCM',false,['decrypt']);
    return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes(row.ciphertext.slice(0,24)),additionalData:aad(s,row.device_id,row.key_id)},k,bytes(row.ciphertext.slice(24))));
  } catch { throw new HttpError(503,'KEY_UNAVAILABLE'); }
}
export const canonical = (audience,path,device,key,time,nonce,hash) => `SDC-HMAC-v1\n${audience}\nPOST\n${path}\n${device}\n${key}\n${time}\n${nonce}\n${hash}`;
export async function verifyDevice(request,raw,env,s,repo,now) {
  const device=request.headers.get('x-sdc-device'), key=request.headers.get('x-sdc-key-id');
  const time=request.headers.get('x-sdc-time'), nonce=request.headers.get('x-sdc-nonce'), sig=request.headers.get('x-sdc-signature');
  if (!uuid(device)||!uuid(key)||!/^\d{10}$/.test(time??'')||!/^[0-9a-f]{32}$/.test(nonce??'')||!keyFormat(sig)||Math.abs(now-Number(time)*1000)>300000)
    throw new HttpError(401,'UNAUTHENTICATED');
  const row=await repo.credential(s.tenant,device,key);
  if (!row) throw new HttpError(401,'UNAUTHENTICATED');
  const secret=await decryptKey(env,s,row);
  const bodyHash=await digest(raw), text=canonical(env.AUDIENCE,new URL(request.url).pathname,device,key,time,nonce,bodyHash);
  const k=await crypto.subtle.importKey('raw',secret,{name:'HMAC',hash:'SHA-256'},false,['verify']);
  if (!await crypto.subtle.verify('HMAC',k,bytes(sig),encode.encode(text))) throw new HttpError(401,'UNAUTHENTICATED');
  if(Math.abs(repo.now()-Number(time)*1000)>300000) throw new HttpError(401,'UNAUTHENTICATED');
  return {device,key,nonce,signedAt:Number(time)*1000,bodyHash,requestHash:await digest(text),epoch:row.policy_epoch,credential:row,realmGuard:credentialRealmGuard(env,s)};
}
export function response(status,data,id) {
  return Response.json({...data,request_id:id},{status,headers:{'cache-control':'no-store','x-content-type-options':'nosniff','content-security-policy':"default-src 'none'; frame-ancestors 'none'"}});
}
export function boundary(request,env,hostName) {
  const u=new URL(request.url);
  if(u.protocol!=='https:'||u.host!==env[hostName]||u.search||u.hash) throw new HttpError(403,'ORIGIN_DENIED');
  return u.pathname;
}
