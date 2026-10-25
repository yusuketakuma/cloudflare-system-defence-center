import test from 'node:test';
import assert from 'node:assert/strict';
import { digest } from '../src/security.js';
import { MAX_TRANSFER_BYTES, TRANSFER_IO_TIMEOUT_MS, transferObjectPrefix, createTransferObjectKey, putOnce, verifyObject, readVerified, deleteObject, listPrefix } from '../fleet/support/transfer-store.js';

// Synthetic object storage only. No binding, fetch, credentials, real realm or customer content.
const encoder=new TextEncoder(),REALM='synthetic-transfer-realm:one';
const TRANSFER='11111111-1111-4111-8111-111111111111',ATTEMPT='22222222-2222-4222-8222-222222222222';
const VERSION='synthetic-version-1';
const copy=structuredClone;
const deferred=()=>{let resolve,reject;const promise=new Promise((yes,no)=>{resolve=yes;reject=no;});return {promise,resolve,reject};};
const invalid=promise=>assert.rejects(promise,e=>e.status===400&&e.code==='SUPPORT_INVALID_OBJECT');
const checksum=bytes=>crypto.subtle.digest('SHA-256',bytes);
function body(chunks,{cancel=()=>{}}={}) {
  let offset=0;
  return new ReadableStream({pull(controller){if(offset===chunks.length)controller.close();else controller.enqueue(chunks[offset++]);},cancel},{highWaterMark:0});
}

class FakeR2 {
  constructor(){this.objects=new Map();this.calls=[];this.version=0;this.canceled=0;this.beforePut=null;this.afterPut=null;}
  summary(object) {
    return {key:object.key,version:object.version,size:object.size,checksums:copy(object.checksums),customMetadata:copy(object.customMetadata)};
  }
  async put(key,value,options) {
    this.calls.push({method:'put',key,value,options:{...options,onlyIf:new Headers(options.onlyIf),customMetadata:copy(options.customMetadata),httpMetadata:copy(options.httpMetadata)}});
    if(this.beforePut)await this.beforePut();
    const raw=value.slice(),sha256=await checksum(raw);
    // No await between the condition and commit: two concurrent create-only writes cannot both win.
    if(options.onlyIf.get('If-None-Match')==='*'&&this.objects.has(key))return null;
    const object={key,raw,size:raw.byteLength,version:'synthetic-version-'+(++this.version),checksums:{sha256},customMetadata:copy(options.customMetadata)};
    this.objects.set(key,object);
    if(this.afterPut)await this.afterPut();
    return this.summary(object);
  }
  async get(key) {
    this.calls.push({method:'get',key});const object=this.objects.get(key);
    if(!object)return null;
    return {...this.summary(object),body:body([object.raw.slice()],{cancel:()=>{this.canceled++;}})};
  }
  async delete(key){this.calls.push({method:'delete',key});this.objects.delete(key);}
  async list(options) {
    this.calls.push({method:'list',options:copy(options)});
    const all=[...this.objects.values()].filter(o=>o.key.startsWith(options.prefix)).sort((a,b)=>a.key.localeCompare(b.key));
    const start=options.cursor?Number(options.cursor.slice('synthetic-page-'.length)):0;
    const objects=all.slice(start,start+options.limit).map(o=>this.summary(o)),truncated=start+objects.length<all.length;
    return {objects,truncated,...(truncated?{cursor:'synthetic-page-'+(start+objects.length)}:{})};
  }
}
async function fixture(bytes=encoder.encode(' { "fixed": true }\n')) {
  const prefix=await transferObjectPrefix(REALM);
  return {prefix,key:prefix+'a'.repeat(32),bytes,
    expected:{sha256:await digest(bytes),size:bytes.byteLength,transfer_id:TRANSFER,attempt_id:ATTEMPT,manifest_hash:'b'.repeat(64)}};
}
async function stored() {
  const f=await fixture(),bucket=new FakeR2();assert.equal((await putOnce(bucket,f.key,f.bytes,f.expected)).state,'stored');return {...f,bucket};
}

test('R4c store generates opaque per-realm random keys without identifiers paths or realm text',async()=>{
  const prefix=await transferObjectPrefix(REALM);assert.equal(prefix,'support-transfer/v1/'+(await digest(REALM)).slice(0,16)+'/');
  assert.notEqual(prefix,await transferObjectPrefix('synthetic-transfer-realm:two'));
  const keys=await Promise.all(Array.from({length:32},()=>createTransferObjectKey(REALM)));
  assert.equal(new Set(keys).size,keys.length);
  for(const key of keys){assert.match(key,/^support-transfer\/v1\/[0-9a-f]{16}\/[0-9a-f]{32}$/);assert.ok(key.startsWith(prefix));assert.equal(key.includes(REALM),false);assert.equal(key.includes(TRANSFER),false);}
  for(const value of ['',null,undefined,{},[],REALM+'\n','../private','https://synthetic.invalid','a'.repeat(129)]){
    await invalid(transferObjectPrefix(value));await invalid(createTransferObjectKey(value));
  }
});

test('R4c store rejects invalid keys descriptors bytes and deadlines before calling the binding',async()=>{
  const f=await fixture(),bucket=new FakeR2();
  for(const key of ['',null,'https://synthetic.invalid/artifact','../artifact',f.key+'/extra',f.key+'\n',f.key+'?query',f.key.replace('support-transfer','other')])await invalid(putOnce(bucket,key,f.bytes,f.expected));
  for(const field of Object.keys(f.expected)){const value={...f.expected};delete value[field];await invalid(putOnce(bucket,f.key,f.bytes,value));}
  for(const value of [null,[],{...f.expected,extra:'SYNTHETIC_REFUSED'},{...f.expected,sha256:'A'.repeat(64)},{...f.expected,manifest_hash:'bad'},{...f.expected,manifest_hash:f.expected.manifest_hash+'\n'},
    {...f.expected,transfer_id:TRANSFER+'\n'},{...f.expected,attempt_id:ATTEMPT+'\n'},
    {...f.expected,transfer_id:'11111111-1111-1111-8111-111111111111'},{...f.expected,attempt_id:'../attempt'},
    ...[0,-0,-1,1.5,NaN,Infinity,MAX_TRANSFER_BYTES+1].map(size=>({...f.expected,size}))])await invalid(putOnce(bucket,f.key,f.bytes,value));
  for(const bytes of ['{}',f.bytes.buffer,f.bytes.slice(1)])await invalid(putOnce(bucket,f.key,bytes,f.expected));
  const changed=f.bytes.slice();changed[0]^=1;await invalid(putOnce(bucket,f.key,changed,f.expected));
  for(const options of [null,[],{timeout:1},{timeoutMs:0},{timeoutMs:-1},{timeoutMs:1.5},{timeoutMs:TRANSFER_IO_TIMEOUT_MS+1}])await invalid(putOnce(bucket,f.key,f.bytes,f.expected,options));
  assert.deepEqual(bucket.calls,[]);assert.equal(bucket.objects.size,0);
});

test('R4c store requires the selected binding method without opening an alternative transport',async()=>{
  const f=await fixture();
  for(const promise of [putOnce({},f.key,f.bytes,f.expected),verifyObject({},f.key,f.expected),readVerified({},f.key,f.expected,VERSION),deleteObject({},f.key),listPrefix({},f.prefix)])
    await assert.rejects(promise,e=>e.status===503&&e.code==='SUPPORT_STORAGE_UNAVAILABLE');
});

test('R4c put creates once with exact checksum fixed metadata and no-store JSON headers',async()=>{
  const f=await fixture(),bucket=new FakeR2(),result=await putOnce(bucket,f.key,f.bytes,f.expected);
  assert.deepEqual(result,{state:'stored',version:'synthetic-version-1',checksum:f.expected.sha256});
  assert.equal(bucket.calls.length,1);const call=bucket.calls[0];assert.equal(call.method,'put');assert.equal(call.key,f.key);
  assert.equal(call.options.onlyIf.get('If-None-Match'),'*');assert.equal(call.options.sha256,f.expected.sha256);
  assert.deepEqual(call.options.httpMetadata,{contentType:'application/json',cacheControl:'no-store'});
  assert.deepEqual(call.options.customMetadata,{sdc_kind:'artifact-v1',transfer_id:TRANSFER,attempt_id:ATTEMPT,manifest_hash:f.expected.manifest_hash});
  assert.deepEqual(bucket.objects.get(f.key).raw,f.bytes);
});

test('R4c put snapshots bytes and descriptor before an asynchronous writer can observe caller mutation',async()=>{
  const f=await fixture(),bucket=new FakeR2(),original=f.bytes.slice(),originalHash=f.expected.sha256;
  const pending=putOnce(bucket,f.key,f.bytes,f.expected);f.bytes.fill(0);f.expected.sha256='c'.repeat(64);f.expected.manifest_hash='d'.repeat(64);
  assert.equal((await pending).state,'stored');assert.deepEqual(bucket.objects.get(f.key).raw,original);
  assert.equal(bucket.calls[0].options.sha256,originalHash);assert.equal(bucket.objects.get(f.key).customMetadata.manifest_hash,'b'.repeat(64));
});

test('R4c concurrent conditional creates serialize at commit and preserve the sole stored bytes',async()=>{
  const f=await fixture(),bucket=new FakeR2(),gate=deferred();let entered=0;const both=deferred();
  bucket.beforePut=()=>{if(++entered===2)both.resolve();return gate.promise;};
  const first=putOnce(bucket,f.key,f.bytes,f.expected),second=putOnce(bucket,f.key,f.bytes,f.expected);
  await both.promise;assert.equal(bucket.objects.size,0);gate.resolve();
  const results=await Promise.all([first,second]);assert.deepEqual(results.map(r=>r.state).sort(),['exists','stored']);
  assert.equal(bucket.calls.length,2);assert.equal(bucket.objects.size,1);assert.equal(bucket.version,1);assert.deepEqual(bucket.objects.get(f.key).raw,f.bytes);
});

test('R4c precondition failure only reports exists and never implies verified availability or overwrites',async()=>{
  const f=await stored(),before=f.bucket.objects.get(f.key).raw.slice(),result=await putOnce(f.bucket,f.key,f.bytes,f.expected);
  assert.deepEqual(result,{state:'exists'});assert.equal(f.bucket.version,1);assert.deepEqual(f.bucket.objects.get(f.key).raw,before);
  assert.deepEqual(f.bucket.calls.map(c=>c.method),['put','put']);
});

test('R4c put never accepts incomplete or conflicting storage acknowledgements as stored',async()=>{
  for(const change of [o=>({...o,key:o.key+'0'}),o=>({...o,size:o.size+1}),o=>({...o,version:''}),o=>({...o,version:'bad\nversion'}),
    o=>({...o,checksums:{}}),o=>({...o,checksums:{sha256:new Uint8Array(32)}}),o=>({...o,customMetadata:{...o.customMetadata,attempt_id:TRANSFER}}),
    o=>({...o,customMetadata:{...o.customMetadata,extra:'SYNTHETIC_REFUSED'}})]){
    const f=await fixture(),bucket=new FakeR2(),put=bucket.put.bind(bucket);bucket.put=async(...args)=>change(await put(...args));
    assert.deepEqual(await putOnce(bucket,f.key,f.bytes,f.expected),{state:'unknown'});
    assert.equal(bucket.objects.size,1);assert.equal(bucket.calls.length,1);assert.equal(bucket.calls[0].method,'put');
  }
});

test('R4c put accepts an equivalent SHA256 view and fixed provider metadata',async()=>{
  const f=await fixture(),bucket=new FakeR2(),put=bucket.put.bind(bucket);
  bucket.put=async(...args)=>{const object=await put(...args);object.checksums.sha256=new Uint8Array(object.checksums.sha256);return object;};
  assert.equal((await putOnce(bucket,f.key,f.bytes,f.expected)).state,'stored');
});

test('R4c thrown PUT and a lost acknowledgement remain unknown without retries or error details',async()=>{
  const f=await fixture();
  for(const committed of [false,true]){
    const bucket=new FakeR2(),put=bucket.put.bind(bucket);
    bucket.put=async(...args)=>{if(committed)await put(...args);else bucket.calls.push({method:'put'});throw new Error('SYNTHETIC_PRIVATE_PROVIDER_DETAIL');};
    const result=await putOnce(bucket,f.key,f.bytes,f.expected);assert.deepEqual(result,{state:'unknown'});assert.equal(bucket.calls.length,1);
    assert.equal(JSON.stringify(result).includes('PRIVATE'),false);assert.equal(bucket.objects.size,committed?1:0);
    if(committed)assert.equal((await verifyObject(bucket,f.key,f.expected)).state,'match');
  }
});

test('R4c timed-out PUT can commit after a negative read and after a returned delete',async t=>{
  const f=await fixture(),bucket=new FakeR2(),gate=deferred(),completed=deferred();t.after(()=>gate.resolve());
  bucket.beforePut=()=>gate.promise;bucket.afterPut=()=>{completed.resolve();};
  assert.deepEqual(await putOnce(bucket,f.key,f.bytes,f.expected,{timeoutMs:5}),{state:'unknown'});
  assert.deepEqual(await verifyObject(bucket,f.key,f.expected),{state:'absent_now'});
  assert.deepEqual(await deleteObject(bucket,f.key),{state:'delete_returned'});
  assert.deepEqual(await verifyObject(bucket,f.key,f.expected),{state:'absent_now'});
  gate.resolve();await completed.promise;
  const later=await verifyObject(bucket,f.key,f.expected);assert.equal(later.state,'match');assert.equal(later.checksum,f.expected.sha256);
  assert.equal(bucket.calls.filter(c=>c.method==='put').length,1);assert.equal(bucket.objects.size,1);
});

test('R4c full verified reads preserve exact raw bytes rather than canonicalizing JSON',async()=>{
  const f=await stored(),result=await verifyObject(f.bucket,f.key,f.expected);
  assert.deepEqual(result,{state:'match',version:'synthetic-version-1',checksum:f.expected.sha256});
  const bytes=await readVerified(f.bucket,f.key,f.expected,VERSION);assert.deepEqual(bytes,f.bytes);assert.notEqual(bytes,f.bytes);
  assert.equal(new TextDecoder().decode(bytes),' { "fixed": true }\n');assert.equal(f.bucket.calls.filter(c=>c.method==='get').length,2);
});

test('R4c read requires the D1-persisted version and cannot adopt a same-byte replacement',async()=>{
  const f=await stored();
  for(const version of [undefined,null,'','bad\nversion',0,{},'a'.repeat(257)])await invalid(readVerified(f.bucket,f.key,f.expected,version));
  assert.deepEqual(f.bucket.calls.map(c=>c.method),['put']);
  const changed='synthetic-replacement-version';f.bucket.objects.get(f.key).version=changed;
  assert.equal((await verifyObject(f.bucket,f.key,f.expected)).version,changed);
  await assert.rejects(readVerified(f.bucket,f.key,f.expected,VERSION),e=>e.status===409&&e.code==='SUPPORT_OBJECT_MISMATCH');
  assert.equal(f.bucket.objects.get(f.key).version,changed);assert.deepEqual(f.bucket.objects.get(f.key).raw,f.bytes);
  assert.equal(f.bucket.calls.filter(c=>c.method==='put').length,1);
});

test('R4c complete body recomputation works without a remote SHA256 and with fragmented reads',async()=>{
  const f=await stored();f.bucket.objects.get(f.key).checksums={};const get=f.bucket.get.bind(f.bucket);
  f.bucket.get=async key=>{const object=await get(key);object.body=body([new Uint8Array(),...Array.from(f.bytes,b=>new Uint8Array([b])),new Uint8Array()]);return object;};
  assert.equal((await verifyObject(f.bucket,f.key,f.expected)).state,'match');assert.deepEqual(await readVerified(f.bucket,f.key,f.expected,VERSION),f.bytes);
});

test('R4c one MiB object reads are bounded and verify every byte',async()=>{
  const bytes=new Uint8Array(MAX_TRANSFER_BYTES);bytes.fill(32);bytes[0]=123;bytes[1]=125;
  const f=await fixture(bytes),bucket=new FakeR2();assert.equal((await putOnce(bucket,f.key,bytes,f.expected)).state,'stored');
  const get=bucket.get.bind(bucket);bucket.get=async key=>{const object=await get(key);object.body=body(Array.from({length:64},(_,i)=>bytes.slice(i*16384,(i+1)*16384)));return object;};
  assert.deepEqual(await readVerified(bucket,f.key,f.expected,VERSION),bytes);assert.equal(bucket.objects.size,1);
});

test('R4c wrong identity metadata checksum or content is never returned as verified data',async()=>{
  const changes=[o=>({...o,key:o.key+'0'}),o=>({...o,size:o.size+1}),o=>({...o,version:''}),o=>({...o,version:'bad\nversion'}),
    o=>({...o,checksums:{sha256:new Uint8Array(32)}}),o=>({...o,customMetadata:{...o.customMetadata,transfer_id:ATTEMPT}}),
    o=>({...o,customMetadata:{...o.customMetadata,manifest_hash:'d'.repeat(64)}}),o=>({...o,customMetadata:{...o.customMetadata,extra:'SYNTHETIC_REFUSED'}})];
  for(const change of changes){
    const f=await stored(),get=f.bucket.get.bind(f.bucket);f.bucket.get=async key=>change(await get(key));
    assert.deepEqual(await verifyObject(f.bucket,f.key,f.expected),{state:'mismatch'});
    await assert.rejects(readVerified(f.bucket,f.key,f.expected,VERSION),e=>e.status===409&&e.code==='SUPPORT_OBJECT_MISMATCH');
    assert.ok(f.bucket.canceled>=1);
  }
  const f=await stored();f.bucket.objects.get(f.key).raw[0]^=1;
  assert.deepEqual(await verifyObject(f.bucket,f.key,f.expected),{state:'mismatch'});
  await assert.rejects(readVerified(f.bucket,f.key,f.expected,VERSION),e=>e.status===409&&e.code==='SUPPORT_OBJECT_MISMATCH');
});

test('R4c short oversized and malformed body chunks do not bypass complete size and hash verification',async()=>{
  const f=await stored(),get=f.bucket.get.bind(f.bucket);
  for(const chunks of [[f.bytes.slice(1)],[f.bytes,new Uint8Array([1])],['SYNTHETIC_NOT_BYTES']]){
    f.bucket.get=async key=>{const object=await get(key);object.body=body(chunks,{cancel:()=>{f.bucket.canceled++;}});return object;};
    assert.deepEqual(await verifyObject(f.bucket,f.key,f.expected),{state:'mismatch'});
  }
  assert.ok(f.bucket.canceled>=2);
});

test('R4c missing or failed streams and missing objects return only fixed unavailable errors',async()=>{
  const f=await fixture(),bucket=new FakeR2();assert.deepEqual(await verifyObject(bucket,f.key,f.expected),{state:'absent_now'});
  await assert.rejects(readVerified(bucket,f.key,f.expected,VERSION),e=>e.status===503&&e.code==='SUPPORT_OBJECT_UNAVAILABLE');
  await putOnce(bucket,f.key,f.bytes,f.expected);const get=bucket.get.bind(bucket);
  for(const stream of [undefined,{},new ReadableStream({start(controller){controller.error(new Error('SYNTHETIC_PRIVATE_STREAM_DETAIL'));}})]){
    bucket.get=async key=>({...await get(key),body:stream});
    assert.deepEqual(await verifyObject(bucket,f.key,f.expected),{state:'unknown'});
  }
  bucket.get=async()=>{throw new Error('SYNTHETIC_PRIVATE_GET_DETAIL');};
  await assert.rejects(readVerified(bucket,f.key,f.expected,VERSION),e=>e.status===503&&e.code==='SUPPORT_OBJECT_UNAVAILABLE'&&!e.message.includes('PRIVATE'));
});

test('R4c deadline leaves late GET data unread and cancels its stream',async t=>{
  const f=await stored(),gate=deferred(),returned=deferred(),get=f.bucket.get.bind(f.bucket);t.after(()=>gate.resolve());let pulls=0,cancels=0;
  f.bucket.get=async key=>{const object=await get(key);await gate.promise;returned.resolve();return {...object,body:new ReadableStream({pull(){pulls++;},cancel(){cancels++;}})};};
  assert.deepEqual(await verifyObject(f.bucket,f.key,f.expected,{timeoutMs:5}),{state:'unknown'});
  gate.resolve();await returned.promise;await new Promise(resolve=>setTimeout(resolve,0));
  assert.equal(cancels,1);assert.ok(pulls<=1);assert.equal(f.bucket.calls.filter(c=>c.method==='get').length,1);
});

test('R4c endless empty chunks cannot starve the bounded read deadline',async()=>{
  const f=await stored();let canceled=0;
  f.bucket.get=async key=>({...f.bucket.summary(f.bucket.objects.get(key)),body:new ReadableStream({pull(controller){controller.enqueue(new Uint8Array());},cancel(){canceled++;}})});
  assert.deepEqual(await verifyObject(f.bucket,f.key,f.expected,{timeoutMs:10}),{state:'unknown'});assert.equal(canceled,1);
});

test('R4c delete reports returned IO only and never turns a timeout into absence or terminal deletion',async t=>{
  const f=await stored();assert.deepEqual(await deleteObject(f.bucket,f.key),{state:'delete_returned'});assert.deepEqual(await verifyObject(f.bucket,f.key,f.expected),{state:'absent_now'});
  const gate=deferred();t.after(()=>gate.resolve());let calls=0;
  const bucket={delete:async()=>{calls++;await gate.promise;throw new Error('SYNTHETIC_PRIVATE_DELETE_DETAIL');}};
  assert.deepEqual(await deleteObject(bucket,f.key,{timeoutMs:5}),{state:'unknown'});assert.equal(calls,1);gate.resolve();await new Promise(resolve=>setTimeout(resolve,0));assert.equal(calls,1);
});

test('R4c list follows explicit cursors across short and empty truncated pages without broad listing',async()=>{
  const f=await fixture(),calls=[],responses=[{objects:[],truncated:true,cursor:'synthetic-next'},
    {objects:[{key:f.key}],truncated:false,cursor:'synthetic-ignore-when-complete'}];
  const bucket={list:async options=>{calls.push(copy(options));return responses.shift();}};
  const first=await listPrefix(bucket,f.prefix);assert.deepEqual(first,{state:'listed',keys:[],cursor:'synthetic-next',truncated:true});
  const second=await listPrefix(bucket,f.prefix,first.cursor);assert.deepEqual(second,{state:'listed',keys:[f.key],cursor:null,truncated:false});
  assert.deepEqual(calls,[{prefix:f.prefix,limit:100,include:['customMetadata']},{prefix:f.prefix,limit:100,include:['customMetadata'],cursor:'synthetic-next'}]);
});

test('R4c list collects only its realm prefix and does not infer completion from a short result count',async()=>{
  const f=await fixture(),bucket=new FakeR2();
  for(let i=0;i<107;i++){const key=f.prefix+i.toString(16).padStart(32,'0');bucket.objects.set(key,{key,raw:f.bytes,size:f.bytes.length,version:'synthetic-'+i,checksums:{},customMetadata:{}});}
  const first=await listPrefix(bucket,f.prefix);assert.equal(first.keys.length,100);assert.equal(first.truncated,true);assert.ok(first.cursor);
  const second=await listPrefix(bucket,f.prefix,first.cursor);assert.equal(second.keys.length,7);assert.equal(second.truncated,false);assert.equal(second.cursor,null);
  assert.equal(new Set([...first.keys,...second.keys]).size,107);assert.equal(bucket.calls.length,2);assert.ok(bucket.calls.every(c=>c.method==='list'));
});

test('R4c malformed foreign duplicate or cyclic pages stay unknown and are never retried automatically',async()=>{
  const f=await fixture(),foreign=await createTransferObjectKey('synthetic-other-realm');
  for(const page of [null,{}, {objects:null,truncated:false},{objects:[],truncated:'false'},
    {objects:Array.from({length:101},(_,i)=>({key:f.prefix+i.toString(16).padStart(32,'0')})),truncated:false},
    {objects:[{key:foreign}],truncated:false},{objects:[{key:f.key},{key:f.key}],truncated:false},{objects:[{}],truncated:false},
    {objects:[{key:'https://synthetic.invalid'}],truncated:false},
    ...[undefined,null,'','synthetic-current','bad\ncursor','synthetic-cursor\n','a'.repeat(2049)].map(cursor=>({objects:[],truncated:true,cursor}))]){
    let calls=0;const bucket={list:async()=>{calls++;return page;}};
    assert.deepEqual(await listPrefix(bucket,f.prefix,'synthetic-current'),{state:'unknown'});assert.equal(calls,1);
  }
});

test('R4c list rejects caller URLs paths broad prefixes and invalid cursors before binding IO',async()=>{
  const f=await fixture(),bucket=new FakeR2();
  for(const prefix of ['',null,'support-transfer/v1/','../','https://synthetic.invalid',f.key,f.prefix+'extra/',f.prefix+'\n',f.prefix.replace('support-transfer','other')])await invalid(listPrefix(bucket,prefix));
  for(const cursor of ['',{},0,'bad\ncursor','synthetic-cursor\n','a'.repeat(2049)])await invalid(listPrefix(bucket,f.prefix,cursor));
  await invalid(listPrefix(bucket,f.prefix,null,{timeoutMs:TRANSFER_IO_TIMEOUT_MS+1}));assert.deepEqual(bucket.calls,[]);
});

test('R4c failed or timed-out list returns unknown without fetching another page',async t=>{
  const f=await fixture();let calls=0;
  assert.deepEqual(await listPrefix({list:async()=>{calls++;throw new Error('SYNTHETIC_PRIVATE_LIST_DETAIL');}},f.prefix),{state:'unknown'});assert.equal(calls,1);
  const gate=deferred();t.after(()=>gate.resolve());calls=0;
  assert.deepEqual(await listPrefix({list:async()=>{calls++;await gate.promise;return {objects:[],truncated:false};}},f.prefix,null,{timeoutMs:5}),{state:'unknown'});
  gate.resolve();await new Promise(resolve=>setTimeout(resolve,0));assert.equal(calls,1);
});
