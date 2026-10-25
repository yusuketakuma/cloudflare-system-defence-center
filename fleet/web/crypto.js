import { HttpError, digest, MAX_BODY } from '../../src/security.js';
import { bytes, uuid } from '../crypto.js';

const encoder=new TextEncoder();
const PATH='/v2/web/observations';
const denied=()=>{throw new HttpError(401,'WEB_UNAUTHENTICATED');};
export const webCanonical=(audience,path,producer,key,time,nonce,bodyHash)=>`SDC-WEB-HMAC-v1\n${audience}\nPOST\n${path}\n${producer}\n${key}\n${time}\n${nonce}\n${bodyHash}`;

/** The caller must separately validate fixed host and current registered credential/policy/realm in its save CAS. */
export async function verifyWebRequest(request,raw,{audience,secret,producerId,keyId,now}={}) {
  try {
    const url=new URL(request.url),producer=request.headers.get('x-sdc-web-producer'),key=request.headers.get('x-sdc-web-key-id');
    const time=request.headers.get('x-sdc-web-time'),nonce=request.headers.get('x-sdc-web-nonce'),signature=request.headers.get('x-sdc-web-signature');
    if(request.method!=='POST'||url.pathname!==PATH||url.search||url.hash||
      typeof audience!=='string'||!/^[A-Za-z0-9:_-]{1,100}$/.test(audience)||typeof secret!=='string'||!/^[0-9a-f]{64}$/.test(secret)||
      !uuid(producerId)||!uuid(keyId)||producer!==producerId||key!==keyId||
      !/^\d{10}$/.test(time??'')||!/^[0-9a-f]{32}$/.test(nonce??'')||!/^[0-9a-f]{64}$/.test(signature??'')||
      !Number.isSafeInteger(now)||now<0||Object.is(now,-0)||Math.abs(now-Number(time)*1000)>300000||
      !(raw instanceof Uint8Array)||raw.byteLength<1||raw.byteLength>MAX_BODY)denied();
    const bodyHash=await digest(raw),text=webCanonical(audience,url.pathname,producer,key,time,nonce,bodyHash);
    const k=await crypto.subtle.importKey('raw',bytes(secret),{name:'HMAC',hash:'SHA-256'},false,['verify']);
    if(!await crypto.subtle.verify('HMAC',k,bytes(signature),encoder.encode(text)))denied();
    return {producer,key,nonce,signedAt:Number(time)*1000,bodyHash,requestHash:await digest(text)};
  } catch {denied();}
}
