import { HttpError, strictJSON, hmac } from '../src/security.js';
import { bytes, keyFormat } from './crypto.js';
const text=new TextEncoder();
function decode(value) {
  if(!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('JWT');
  // padding補完を署名用decode(support/signatures.js等)と統一する。
  const b64=value.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-value.length%4)%4);
  return Uint8Array.from(atob(b64),c=>c.charCodeAt(0));
}
// 発行者固定JWKSの短期キャッシュ(kid不一致時のみ再取得)。fail-closedは維持し、
// 未認証要求ごとの外部fetchを避ける。
// fetcher(差し替え可能)をキーにするWeakMap。本番のdefault fetchでは300秒TTLで再利用、
// テスト等でfetcher差し替え時は自動的にエントリが分離・解放される。
const jwksCache=new WeakMap(),JWKS_TTL_MS=300000,JWKS_REFETCH_MS=60000,JWKS_STALE_MS=600000;
async function accessJwks(issuer,kid,now,fetcher,{force=false}={}) {
  const cached=jwksCache.get(fetcher);
  // kid既知→キャッシュ応答。kid未知(偽造kidによるfetch誘発)は直近取得から60秒未満なら再取得しない。
  if(!force&&cached&&cached.expiry>now&&(cached.jwks.keys?.some(k=>k.kid===kid)||now-cached.lastFetch<JWKS_REFETCH_MS))return {jwks:cached.jwks,fresh:false};
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),10000);
  let jwks;
  try {
    // Workers rejects redirect:'error'; 'manual' plus the !r.ok check below refuses every 3xx.
    const r=await fetcher(issuer+'/cdn-cgi/access/certs',{redirect:'manual',signal:controller.signal,headers:{accept:'application/json'}});
    if(!r.ok||!r.body) throw new Error('JWKS');
    const reader=r.body.getReader();let length=0;const chunks=[];
    try { for(;;) { const {value,done}=await reader.read();if(done)break;length+=value.length;if(length>16384){reader.cancel().catch(()=>{});throw new Error('JWKS');}chunks.push(value); } }finally{reader.releaseLock();}
    const all=new Uint8Array(length);let offset=0;for(const c of chunks){all.set(c,offset);offset+=c.length;}
    jwks=strictJSON(new TextDecoder('utf-8',{fatal:true}).decode(all));
  } catch(e) { clearTimeout(timer);if(cached&&now-cached.lastFetch<JWKS_STALE_MS)return {jwks:cached.jwks,fresh:false};throw new HttpError(503,'ACCESS_UNAVAILABLE'); }
  clearTimeout(timer);
  jwksCache.set(fetcher,{jwks,expiry:now+JWKS_TTL_MS,lastFetch:now});
  return {jwks,fresh:true};
}
export async function verifiedAccessIdentity(request,env,now,fetcher=fetch) {
  try {
    const issuer=env.ACCESS_ISSUER;
    if(typeof issuer!=='string'||!/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(issuer)||!env.ACCESS_AUDIENCE) throw new HttpError(503,'ACCESS_UNAVAILABLE');
    const token=request.headers.get('cf-access-jwt-assertion');
    if(!token||token.length>8192) throw new Error('JWT');
    const parts=token.split('.');if(parts.length!==3) throw new Error('JWT');
    const header=strictJSON(new TextDecoder('utf-8',{fatal:true}).decode(decode(parts[0])));
    const claims=strictJSON(new TextDecoder('utf-8',{fatal:true}).decode(decode(parts[1])));
    if(header.alg!=='RS256'||typeof header.kid!=='string'||header.kid.length>128||claims.iss!==issuer||
      !Array.isArray(claims.aud)||!claims.aud.includes(env.ACCESS_AUDIENCE)||typeof claims.sub!=='string'||!claims.sub||claims.sub.length>200||
      !Number.isSafeInteger(claims.exp)||!Number.isSafeInteger(claims.nbf)||claims.exp*1000<=now||claims.nbf*1000>now) throw new Error('JWT');
    const fetched=await accessJwks(issuer,header.kid,now,fetcher);
    const find=doc=>doc.keys?.find(k=>k.kid===header.kid&&k.kty==='RSA'&&(!k.alg||k.alg==='RS256')&&(!k.use||k.use==='sig'));
    const verifyWith=async jwk=>{
      const key=await crypto.subtle.importKey('jwk',jwk,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
      return crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,decode(parts[2]),text.encode(parts[0]+'.'+parts[1]));
    };
    let jwk=find(fetched.jwks);
    if(!(jwk&&await verifyWith(jwk))) {
      // 鍵更新(同kidで材料更新)のみ再取得を許す。kid不在は60秒間隔のJWKS_REFETCH_MSに委ね、
      // 未知kidを持つ偽造要求では外部fetchを発生させない。
      if(fetched.fresh||!jwk) throw new Error('JWT');
      const retried=await accessJwks(issuer,header.kid,now,fetcher,{force:true});
      jwk=find(retried.jwks);if(!jwk||!await verifyWith(jwk)) throw new Error('JWT');
    }
    const identity={issuer,subject:claims.sub,expiresAt:claims.exp*1000};
    return identity;
  } catch(e) { if(e instanceof HttpError)throw e;throw new HttpError(401,'ACCESS_DENIED'); }
}
export async function accessIdentity(request,env,repo,tenant,now,fetcher=fetch) {
  const identity=await verifiedAccessIdentity(request,env,now,fetcher);
  if(!await repo.membership(tenant,identity))throw new HttpError(403,'MEMBERSHIP_DENIED');
  return identity;
}
export async function csrfToken(env,identity,now,tenant='self') {
  if(!keyFormat(env.CSRF_SECRET)) throw new HttpError(503,'CSRF_UNAVAILABLE');
  const expiry=String(Math.floor(now/1000)+900);
  return expiry+'.'+await hmac(env.CSRF_SECRET,JSON.stringify(['sdc-csrf-v1',identity.issuer,identity.subject,tenant,expiry]));
}
export async function verifyCSRF(request,env,identity,token,now,tenant='self') {
  if(request.headers.get('origin')!=='https://'+env.CONSOLE_HOST||typeof token!=='string'||!/^\d{10}\.[0-9a-f]{64}$/.test(token)||!keyFormat(env.CSRF_SECRET)) throw new HttpError(403,'CSRF_DENIED');
  const [expiry,signature]=token.split('.');
  if(Number(expiry)*1000<=now||Number(expiry)*1000>now+900000) throw new HttpError(403,'CSRF_DENIED');
  const key=await crypto.subtle.importKey('raw',bytes(env.CSRF_SECRET),{name:'HMAC',hash:'SHA-256'},false,['verify']);
  if(!await crypto.subtle.verify('HMAC',key,bytes(signature),text.encode(JSON.stringify(['sdc-csrf-v1',identity.issuer,identity.subject,tenant,expiry])))) throw new HttpError(403,'CSRF_DENIED');
  identity.csrfExpiresAt=Number(expiry)*1000;
}
