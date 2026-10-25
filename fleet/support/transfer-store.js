import { HttpError, exactFields, digest, hex } from '../../src/security.js';
import { uuid } from '../crypto.js';

export const MAX_TRANSFER_BYTES=1048576;
export const TRANSFER_IO_TIMEOUT_MS=10000;
const KEY=/^support-transfer\/v1\/[0-9a-f]{16}\/[0-9a-f]{32}$(?![\s\S])/;
const PREFIX=/^support-transfer\/v1\/[0-9a-f]{16}\/$(?![\s\S])/;
const HASH=/^[0-9a-f]{64}$(?![\s\S])/;
const unknown=()=>({state:'unknown'});
const invalid=()=>{throw new HttpError(400,'SUPPORT_INVALID_OBJECT');};
const check=ok=>{if(!ok)invalid();};
const opaque=(v,max)=>typeof v==='string'&&v.length>0&&v.length<=max&&/^[\x21-\x7e]+$(?![\s\S])/.test(v);

export async function transferObjectPrefix(realmEpoch) {
  check(typeof realmEpoch==='string'&&/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$(?![\s\S])/.test(realmEpoch));
  return 'support-transfer/v1/'+(await digest(realmEpoch)).slice(0,16)+'/';
}
export async function createTransferObjectKey(realmEpoch) {
  return await transferObjectPrefix(realmEpoch)+hex(crypto.getRandomValues(new Uint8Array(16)));
}
function key(value){check(typeof value==='string'&&KEY.test(value));return value;}
function expected(value) {
  try{exactFields(value,['sha256','size','transfer_id','attempt_id','manifest_hash']);}catch{invalid();}
  check(typeof value.sha256==='string'&&HASH.test(value.sha256)&&typeof value.manifest_hash==='string'&&HASH.test(value.manifest_hash));
  check(Number.isSafeInteger(value.size)&&value.size>0&&value.size<=MAX_TRANSFER_BYTES&&uuid(value.transfer_id)&&value.transfer_id.length===36&&uuid(value.attempt_id)&&value.attempt_id.length===36);
  return Object.freeze({...value});
}
function timeout(options={}) {
  check(options&&typeof options==='object'&&!Array.isArray(options)&&Object.keys(options).every(k=>k==='timeoutMs'));
  const ms=options.timeoutMs??TRANSFER_IO_TIMEOUT_MS;
  check(Number.isSafeInteger(ms)&&ms>=1&&ms<=TRANSFER_IO_TIMEOUT_MS);return ms;
}
function method(bucket,name) {
  if(typeof bucket?.[name]!=='function')throw new HttpError(503,'SUPPORT_STORAGE_UNAVAILABLE');
}
// R2 binding operations cannot be canceled. A deadline only ends our wait and leaves the outcome unknown.
async function bounded(action,options) {
  const ms=timeout(options),controller=new AbortController();let timer;
  const end=new Promise(resolve=>{timer=setTimeout(()=>{controller.abort();resolve(unknown());},ms);});
  try{return await Promise.race([Promise.resolve().then(()=>action(controller.signal)).catch(unknown),end]);}
  finally{clearTimeout(timer);}
}
const metadata=e=>({sdc_kind:'artifact-v1',transfer_id:e.transfer_id,attempt_id:e.attempt_id,manifest_hash:e.manifest_hash});
function sameMetadata(object,e) {
  const m=object?.customMetadata,wanted=metadata(e);
  return m&&typeof m==='object'&&Object.keys(m).length===4&&Object.entries(wanted).every(([k,v])=>Object.hasOwn(m,k)&&m[k]===v);
}
function checksum(object) {
  const value=object?.checksums?.sha256;
  if(value instanceof ArrayBuffer&&value.byteLength===32)return hex(new Uint8Array(value));
  if(ArrayBuffer.isView(value)&&value.byteLength===32)return hex(new Uint8Array(value.buffer,value.byteOffset,value.byteLength));
  return null;
}
function identity(object,k,e) {
  return object&&object.key===k&&object.size===e.size&&opaque(object.version,256)&&sameMetadata(object,e);
}
function discard(body){try{body?.cancel?.().catch(()=>{});}catch{ /* Only a best-effort stream cancellation, never write evidence. */ }}

/** Caller must validate the registered closed payload and current D1 authorization before this I/O. Never accepts HTTP keys. */
export async function putOnce(bucket,objectKey,bytes,value,options) {
  const k=key(objectKey),e=expected(value);method(bucket,'put');timeout(options);
  check(bytes instanceof Uint8Array&&bytes.byteLength===e.size);
  const fixed=bytes.slice();check(await digest(fixed)===e.sha256);
  return bounded(async signal=>{
    const object=await bucket.put(k,fixed,{onlyIf:new Headers({'If-None-Match':'*'}),sha256:e.sha256,
      httpMetadata:{contentType:'application/json',cacheControl:'no-store'},customMetadata:metadata(e)});
    if(signal.aborted)return unknown();
    if(object===null)return {state:'exists'};
    return identity(object,k,e)&&checksum(object)===e.sha256?{state:'stored',version:object.version,checksum:e.sha256}:unknown();
  },options);
}

async function readBody(body,e,signal) {
  if(typeof body?.getReader!=='function')throw new Error('INVALID_OBJECT_BODY');
  const reader=body.getReader(),bytes=new Uint8Array(e.size);let length=0,reads=0;
  const abort=()=>{try{reader.cancel().catch(()=>{});}catch{}};
  signal.addEventListener('abort',abort,{once:true});
  try {
    while(true) {
      if(signal.aborted)throw new Error('OBJECT_TIMEOUT');
      const {value,done}=await reader.read();if(signal.aborted)throw new Error('OBJECT_TIMEOUT');
      if(done)break;
      if(!(value instanceof Uint8Array)||value.byteLength>e.size-length){abort();return null;}
      bytes.set(value,length);length+=value.byteLength;
      // Bounded storage and periodic yielding also handle providers emitting arbitrarily small/empty chunks.
      if(++reads%256===0)await new Promise(resolve=>setTimeout(resolve,0));
    }
    if(length!==e.size)return null;
    return await digest(bytes)===e.sha256?bytes:null;
  } finally {signal.removeEventListener('abort',abort);try{reader.releaseLock();}catch{}}
}
async function inspect(bucket,k,e,options,withBytes) {
  method(bucket,'get');
  return bounded(async signal=>{
    const object=await bucket.get(k);
    if(signal.aborted){discard(object?.body);return unknown();}
    if(object===null)return {state:'absent_now'};
    if(!identity(object,k,e)){discard(object?.body);return {state:'mismatch'};}
    const storedChecksum=checksum(object);
    if(storedChecksum!==null&&storedChecksum!==e.sha256){discard(object.body);return {state:'mismatch'};}
    const bytes=await readBody(object.body,e,signal);
    if(signal.aborted)return unknown();
    if(bytes===null)return {state:'mismatch'};
    return {state:'match',version:object.version,checksum:e.sha256,...(withBytes?{bytes}:{})};
  },options);
}
/** absent_now is an observation, never proof that an earlier unknown PUT is terminal. */
export async function verifyObject(bucket,objectKey,value,options) {
  return inspect(bucket,key(objectKey),expected(value),options,false);
}
/** The API caller must repeat current D1 permission/state/expiry checks before releasing these bytes. */
export async function readVerified(bucket,objectKey,value,expectedVersion,options) {
  check(opaque(expectedVersion,256));
  const result=await inspect(bucket,key(objectKey),expected(value),options,true);
  if(result.state==='match'&&result.version===expectedVersion)return result.bytes;
  const mismatch=result.state==='mismatch'||result.state==='match';
  throw new HttpError(mismatch?409:503,mismatch?'SUPPORT_OBJECT_MISMATCH':'SUPPORT_OBJECT_UNAVAILABLE');
}
/** A returned delete does not settle any writer. The D1/GC caller owns terminal-writer and absence checks. */
export async function deleteObject(bucket,objectKey,options) {
  const k=key(objectKey);method(bucket,'delete');
  return bounded(async signal=>{await bucket.delete(k);return signal.aborted?unknown():{state:'delete_returned'};},options);
}
/** The GC caller persists the cursor and tracks multi-page cycles; a short or empty page can still be truncated. */
export async function listPrefix(bucket,realmPrefix,cursor=null,options) {
  check(typeof realmPrefix==='string'&&PREFIX.test(realmPrefix)&&(cursor===null||opaque(cursor,2048)));method(bucket,'list');
  return bounded(async signal=>{
    const page=await bucket.list({prefix:realmPrefix,limit:100,include:['customMetadata'],...(cursor===null?{}:{cursor})});
    if(signal.aborted)return unknown();
    if(!page||!Array.isArray(page.objects)||page.objects.length>100||typeof page.truncated!=='boolean')return unknown();
    const keys=page.objects.map(o=>o?.key);
    if(keys.some(k=>typeof k!=='string'||!KEY.test(k)||!k.startsWith(realmPrefix))||new Set(keys).size!==keys.length)return unknown();
    if(page.truncated&&(!opaque(page.cursor,2048)||page.cursor===cursor))return unknown();
    return {state:'listed',keys,cursor:page.truncated?page.cursor:null,truncated:page.truncated};
  },options);
}
