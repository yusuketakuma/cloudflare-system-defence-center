import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { TRANSFER_PURPOSES, TRANSFER_LIMITS, TRANSFER_STATES, TRANSFER_DENIALS, validateTransferTypedPayload, validateTransferControl, validateTransferAdmin, declaredContent, contentTransferId, hashTransferRequest } from '../fleet/support/transfer-wire.js';
import { TRANSFER_PAYLOADS } from '../fleet/support/transfer-payloads.js';

const schemaURL=new URL('../contracts/support/transfer-api.schema.json',import.meta.url),apiURL=new URL('../docs/api/transfer-openapi.yaml',import.meta.url);
const schema=JSON.parse(readFileSync(schemaURL,'utf8')),fixture=JSON.parse(readFileSync(new URL('../contracts/support/transfer-api-vectors.json',import.meta.url),'utf8')),api=JSON.parse(readFileSync(apiURL,'utf8'));
const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v),equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
// Same closed keyword subset as the other contract tests; shape only.
function matches(d,v) {
  if(d.$ref)return matches(schema.$defs[d.$ref.split('/').pop()],v);
  if('const'in d&&!equal(v,d.const))return false;if(d.enum&&!d.enum.some(e=>equal(v,e)))return false;
  if(d.oneOf&&d.oneOf.filter(e=>matches(e,v)).length!==1)return false;
  if(d.type){const ok={object:object(v),array:Array.isArray(v),string:typeof v==='string',integer:Number.isInteger(v),boolean:typeof v==='boolean',null:v===null}[d.type];if(!ok)return false;}
  if(typeof v==='number'&&(d.minimum!==undefined&&v<d.minimum||d.maximum!==undefined&&v>d.maximum))return false;
  if(typeof v==='string'&&(d.pattern&&!new RegExp(d.pattern).test(v)||d.maxLength!==undefined&&v.length>d.maxLength))return false;
  if(Array.isArray(v)&&(d.minItems!==undefined&&v.length<d.minItems||d.maxItems!==undefined&&v.length>d.maxItems||d.items&&v.some(e=>!matches(d.items,e))))return false;
  if(object(v)){if(d.required?.some(k=>!Object.hasOwn(v,k)))return false;if(d.additionalProperties===false&&Object.keys(v).some(k=>!Object.hasOwn(d.properties??{},k)))return false;
    if(Object.entries(d.properties??{}).some(([k,e])=>Object.hasOwn(v,k)&&!matches(e,v[k])))return false;}
  return true;
}
const runtime={TransferRequest:v=>validateTransferTypedPayload('transfer-request',v,{now:fixture.now}),TransferDelivery:v=>validateTransferTypedPayload('transfer-delivery',v,{now:fixture.now}),
  Poll:v=>validateTransferControl('poll',v),Prepare:v=>validateTransferControl('prepare',v),Status:v=>validateTransferControl('status',v),Fetch:v=>validateTransferControl('fetch',v),Receipt:v=>validateTransferControl('receipt',v),
  Propose:v=>validateTransferAdmin('propose',structuredClone(v)),Approve:v=>validateTransferAdmin('approve',structuredClone(v)),Revoke:v=>validateTransferAdmin('revoke',structuredClone(v))};
const accepts=async(name,v)=>{try{await runtime[name](v);return true;}catch{return false;}};

test('R4c wire vectors match only their closed definitions and the runtime validators agree',async()=>{
  assert.equal(fixture.positive.length,19);assert.equal(fixture.negative.length,23);
  for(const e of fixture.positive){assert.equal(matches(schema.$defs[e.definition],e.value),true,e.name);if(runtime[e.definition])assert.equal(await accepts(e.definition,e.value),true,e.name);}
  for(const e of fixture.negative){if(runtime[e.definition])assert.equal(await accepts(e.definition,e.value),false,e.name);else assert.equal(matches(schema.$defs[e.definition],e.value),false,e.name);}
  const read=fixture.positive.find(e=>e.definition==='ReadResponse').value;
  assert.equal(matches(schema.$defs.ReadResponse,{...read,transfers:Array(101).fill(read.transfers[0])}),false);
  const policy=fixture.positive.find(e=>e.definition==='Policy').value;
  assert.equal(matches(schema.$defs.Policy,{...policy,registrations:[]}),false);
  assert.equal(matches(schema.$defs.Policy,{...policy,registrations:Array(4).fill(policy.registrations[0])}),false);
});

test('R4c typed payloads bind the request hash, registry row, both actor roles and a five minute window',async()=>{
  const req=fixture.positive[0].value;assert.equal(req.request_hash,await hashTransferRequest(req));
  await assert.rejects(validateTransferTypedPayload('transfer-request',req,{now:req.expires_at}));
  assert.ok(await validateTransferTypedPayload('transfer-request',req,{now:req.expires_at,allowExpired:true}));
  const same={...req,approved_by:req.requested_by};same.request_hash=await hashTransferRequest(same);
  assert.equal((await validateTransferTypedPayload('transfer-request',same,{now:fixture.now})).approved_by,req.requested_by);
  const future={...req,issued_at:fixture.now+1001,not_before:fixture.now+1001,expires_at:fixture.now+2000};future.request_hash=await hashTransferRequest(future);
  await assert.rejects(validateTransferTypedPayload('transfer-request',future,{now:fixture.now}));
  for(const purpose of ['operation','restart-operation','consent-preview'])await assert.rejects(validateTransferTypedPayload(purpose,req,{now:fixture.now}));
  assert.deepEqual(schema['x-purposes'],TRANSFER_PURPOSES);assert.deepEqual(schema['x-limits'],JSON.parse(JSON.stringify(TRANSFER_LIMITS)));
  assert.deepEqual(schema['x-states'],{progress:TRANSFER_STATES,denial:TRANSFER_DENIALS});
  assert.deepEqual(schema.$defs.TransferRequest.properties.payload_schema.enum,TRANSFER_PAYLOADS.filter(r=>r.direction==='device_to_central').map(r=>r.payload_schema));
});

test('R4c content authentication reads only signed path and declared headers before the body',()=>{
  const id='0000000a-0000-4000-8000-00000000000b',h='a'.repeat(64);
  assert.equal(contentTransferId('/v2/support/transfers/content/'+id),id);
  for(const p of ['/v2/support/transfers/content/','/v2/support/transfers/content/'+id+'/x','/v2/support/transfers/content/'+id.toUpperCase(),'/v2/support/transfers/prepare'])assert.throws(()=>contentTransferId(p));
  const req=headers=>new Request('https://support.invalid/v2/support/transfers/content/'+id,{method:'POST',headers:{'content-type':'application/json','x-sdc-content-sha256':h,'content-length':'4096',...headers},body:'{}'});
  assert.deepEqual(declaredContent(req()),{sha256:h,size:4096});
  for(const headers of [{'x-sdc-content-sha256':'A'.repeat(64)},{'content-length':'1048577'},{'content-length':'1'},{'content-length':'012'},{'content-encoding':'gzip'},{range:'bytes=0-1'},{'content-type':'application/octet-stream'}])
    assert.throws(()=>declaredContent(req(headers)),JSON.stringify(headers));
});

test('R4c OpenAPI routes are new, POST-only, no-store and never reuse R4a/R4b paths or expose URLs',()=>{
  const old=['restart-openapi.yaml','restart-registration-openapi.yaml'].flatMap(f=>Object.keys(JSON.parse(readFileSync(new URL(f,apiURL),'utf8')).paths));
  assert.equal(Object.keys(api.paths).length,11);
  for(const [path,item] of Object.entries(api.paths)) {
    assert.deepEqual(Object.keys(item),['post'],path);assert.ok(!old.includes(path),path);assert.match(path,/^\/(v2|admin\/v1)\/support\/transfers\//);
    for(const r of Object.values(item.post.responses)){const x=r.$ref?api.components.responses.TransferError:r;assert.equal(x.headers['Cache-Control'].schema.const,'no-store',path);}
  }
  assert.equal(api.paths['/v2/support/transfers/content/{transfer_id}'].post['x-max-raw-bytes'],1048576);
  assert.deepEqual(api.paths['/v2/support/transfers/content/{transfer_id}'].post.responses['408'],{$ref:'#/components/responses/TransferError'});
  for(const [kind,definition] of Object.entries({propose:'ProposeResponse',approve:'ApproveResponse',revoke:'RevokeResponse',read:'ReadResponse'}))
    assert.equal(api.paths['/admin/v1/support/transfers/'+kind].post.responses['200'].content['application/json'].schema.$ref,'../../contracts/support/transfer-api.schema.json#/$defs/'+definition);
  const codes=schema.$defs.ErrorResponse.properties.code.enum;
  for(const code of ['SUPPORT_TRANSFER_TIMEOUT','SUPPORT_TRANSFER_RECONCILING','SUPPORT_TRANSFER_POLICY_UNAVAILABLE','SUPPORT_INVALID_OBJECT','SUPPORT_STORAGE_UNAVAILABLE','SUPPORT_OBJECT_MISMATCH','SUPPORT_OBJECT_UNAVAILABLE','UNSUPPORTED_MEDIA','UNSUPPORTED_ENCODING','EMPTY_BODY','INVALID_UTF8','ACCESS_UNAVAILABLE','CSRF_UNAVAILABLE','DIAGNOSTIC_GUARD_UNAVAILABLE','PROVISION_CONFIG_UNAVAILABLE','PROVISION_GUARD_UNAVAILABLE'])assert.ok(codes.includes(code),code);
  assert.doesNotMatch(JSON.stringify(api),/X-SDC-Transfer-ID/);
  for(const d of Object.values(schema.$defs))for(const k of Object.keys(d.properties??{}))assert.ok(!['key','url','path','bucket','filename'].includes(k),k);
  (function closed(v){if(!v||typeof v!=='object')return;if(v.type==='object'){assert.equal(v.additionalProperties,false);assert.deepEqual([...v.required].sort(),Object.keys(v.properties).sort());}Object.values(v).forEach(closed);})(schema);
});
