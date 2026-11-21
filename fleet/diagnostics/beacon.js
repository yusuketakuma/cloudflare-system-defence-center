import { HttpError, exactFields, strictJSON, digest, readJSON } from '../../src/security.js';
import { boundary, response } from '../crypto.js';
import { VERSIONS, PLATFORM_COMPONENTS, PLATFORM_CODES, LIMITS } from './contracts.js';

const encoder=new TextEncoder();
const hex=bytes=>[...bytes].map(b=>b.toString(16).padStart(2,'0')).join('');
async function hmac(secret,text) {
  const key=await crypto.subtle.importKey('raw',encoder.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  return hex(new Uint8Array(await crypto.subtle.sign('HMAC',key,encoder.encode(text))));
}

// 転送側: createPlatformLogObserver の write 関数。固定recordをHMAC署名して
// 最小受信Worker(beacon)へPOSTする。返り値falseでobserver側が不達を扱う。
export function createBeaconForwarder({url,key,fetcher=fetch}={}) {
  if(typeof url!=='string'||!url.startsWith('https://')||typeof key!=='string'||key.length<32)return null;
  return async record=>{
    try {
      const body=JSON.stringify(record);
      const res=await fetcher(url,{method:'POST',redirect:'manual',
        headers:{'content-type':'application/json','x-sdc-signature':`v1=${await hmac(key,body)}`},body});
      return res.status>=200&&res.status<300;
    } catch {return false;}
  };
}

// 受信側: 独立最小Worker。固定platform-fault recordのみを検証して保存する
// (tenant分離・Access認証は持たず、HMACの共有秘密だけで閉じる)。
export function createBeaconWorker(clock=()=>Date.now()) {
  return {async fetch(request,env) {
    const id=crypto.randomUUID();
    try {
      const path=boundary(request,env,'BEACON_HOST');
      if(path==='/health'&&request.method==='GET')return response(200,{code:'ok'},id);
      if(path!=='/v1/platform-beacon'||request.method!=='POST'||request.headers.has('range'))throw new HttpError(400,'UNKNOWN_ROUTE');
      if(typeof env.BEACON_KEY!=='string'||env.BEACON_KEY.length<32)throw new HttpError(503,'BEACON_CONFIG_UNAVAILABLE');
      const {raw}=await readJSON(request);
      const sig=request.headers.get('x-sdc-signature');
      if(typeof sig!=='string'||!/^v1=[0-9a-f]{64}$/.test(sig))throw new HttpError(401,'UNAUTHENTICATED');
      const text=new TextDecoder().decode(raw);
      const key=await crypto.subtle.importKey('raw',encoder.encode(env.BEACON_KEY),{name:'HMAC',hash:'SHA-256'},false,['verify']);
      const bytes=Uint8Array.from(sig.slice(3).match(/../g),b=>Number.parseInt(b,16));
      if(!await crypto.subtle.verify('HMAC',key,bytes,encoder.encode(text)))throw new HttpError(401,'UNAUTHENTICATED');
      const record=strictJSON(text);
      exactFields(record,['schema_version','component','code','bucket_start']);
      if(record.schema_version!==VERSIONS.platformFault||!PLATFORM_COMPONENTS.includes(record.component)
        ||!PLATFORM_CODES.includes(record.code)||!Number.isSafeInteger(record.bucket_start)
        ||record.bucket_start<0||record.bucket_start%LIMITS.bucket_ms!==0)throw new HttpError(400,'INVALID_BEACON');
      const hash=await digest(text);
      const result=await env.FLEET_DB.prepare(`INSERT OR IGNORE INTO platform_beacon(component,code,bucket_start,body_hash,received_at)
        VALUES(?,?,?,?,?)`).bind(record.component,record.code,record.bucket_start,hash,clock()).run();
      // 冪等: 同recordの再送は409ではなくacceptedを返す(転送側は成功扱いで止める)。
      return response(200,{code:'accepted',stored:result.meta?.changes===1},id);
    } catch(error) {
      return response(error instanceof HttpError?error.status:503,{code:error instanceof HttpError?error.code:'BEACON_UNAVAILABLE'},id);
    }
  }};
}
export default createBeaconWorker();
