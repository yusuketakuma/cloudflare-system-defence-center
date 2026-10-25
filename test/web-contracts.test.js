import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { validateWebObservation, validateWebQuery } from '../fleet/web/contracts.js';
import { verifyWebRequest, webCanonical } from '../fleet/web/crypto.js';
import { canonical as fleetCanonical } from '../fleet/crypto.js';
import { digest, hmac, v1Canonical } from '../src/security.js';

const fixture=JSON.parse(readFileSync(new URL('../contracts/web/hmac-vectors.json',import.meta.url),'utf8'));
const first=fixture.vectors[0],NOW=fixture.now,DAY=86400000;
const event=(changes={})=>({...JSON.parse(first.raw_json),...changes});
const options=(changes={})=>({now:NOW,expected:{...fixture.expected},...changes});
const query=(changes={})=>({schema_version:'sdc.web.v1',query_id:'55555555-5555-4555-9555-555555555555',limit:100,before:null,...changes});
const authOptions=(changes={})=>({audience:fixture.audience,secret:fixture.secret,producerId:fixture.producer_id,keyId:fixture.key_id,now:NOW,...changes});
const request=(vector=first,{path=vector.path,method='POST',headers={}}={})=>new Request('https://synthetic.invalid'+path,{method,headers:{...vector.headers,...headers},...(method==='POST'?{body:vector.raw_json}:{})});
const raw=vector=>new TextEncoder().encode(vector.raw_json);
const invalid=fn=>assert.throws(fn,error=>error.status===400&&error.code==='WEB_INVALID_EVENT');
const denied=fn=>assert.throws(fn,error=>error.status===403&&error.code==='WEB_SCOPE_DENIED');
const invalidTime=fn=>assert.throws(fn,error=>error.status===400&&error.code==='WEB_EVENT_TIME_INVALID');
const unauthenticated=promise=>assert.rejects(promise,error=>error.status===401&&error.code==='WEB_UNAUTHENTICATED');

test('R6 closed observations keep Access authentication and app authentication membership permission decisions distinct',()=>{
  for(const [source_kind,pairs]of [['application',[['app.auth_required','AUTH_REQUIRED'],['app.membership_denied','CLINICAL_ACCESS_REQUIRED'],['app.permission_denied','INSUFFICIENT_PERMISSION']]],['access_edge',[['access.auth_allowed','ACCESS_ALLOWED'],['access.auth_denied','ACCESS_DENIED'],['access.auth_unknown','ACCESS_UNKNOWN']]]])for(const [kind,code]of pairs) {
    const value=event({source_kind,kind,code});assert.equal(validateWebObservation(value,options({expected:{...fixture.expected,source_kind}})),value);
  }
});

test('R6 event has exactly the fifteen listed fields and never carries IP subjects private data or raw request material',()=>{
  for(const key of Object.keys(event())){const value=event();delete value[key];invalid(()=>validateWebObservation(value,options()));}
  for(const key of ['ip','client_ip','subject','subject_hash','patient_id','patient_name','secret','log','raw_log','path','url','headers','body','count_total','sampling_rate'])invalid(()=>validateWebObservation({...event(),[key]:'synthetic-not-collected'},options()));
  for(const changes of [{schema_version:'sdc.heartbeat.v1'},{event_id:'11111111-1111-1111-8111-111111111111'},{count:0},{count:2},{count:'1'}])invalid(()=>validateWebObservation(event(changes),options()));
});

test('R6 producer capability is an independent mandatory closed eight-field expected object',()=>{
  for(const opts of [undefined,{},options({expected:undefined}),options({expected:null}),options({expected:[]}),options({expected:JSON.stringify(fixture.expected)}),options({expected:{...fixture.expected,extra:true}})])invalid(()=>validateWebObservation(event(),opts));
  for(const key of Object.keys(fixture.expected)){const expected={...fixture.expected};delete expected[key];invalid(()=>validateWebObservation(event(),options({expected})));}
  for(const changes of [{asset_id:'invalid'},{app_id:'../app'},{boundary_id:'https://synthetic.invalid'},{max_coverage:'assumed'},{source_kind:'unregistered'}])invalid(()=>validateWebObservation(event(),options({expected:{...fixture.expected,...changes}})));
});

test('R6 valid but different tenant installation asset environment app boundary or source capability is denied',()=>{
  for(const [key,value]of Object.entries({tenant:'tenant-b',installation:'installation-b',asset_id:'66666666-6666-4666-8666-666666666666',environment:'other',app_id:'synthetic.other.v1',boundary_id:'synthetic.other.v1'}))denied(()=>validateWebObservation(event({[key]:value}),options()));
  denied(()=>validateWebObservation(event({source_kind:'access_edge',kind:'access.auth_denied',code:'ACCESS_DENIED'}),options()));
});

test('R6 coverage cannot exceed the independently registered cap and never upgrades sampled or unknown observations',()=>{
  const levels=['unknown','sampled','complete'];
  for(const max_coverage of levels)for(const coverage of levels) {
    const value=event({coverage}),opts=options({expected:{...fixture.expected,max_coverage}});
    if(levels.indexOf(coverage)>levels.indexOf(max_coverage))denied(()=>validateWebObservation(value,opts));
    else {assert.equal(validateWebObservation(value,opts),value);assert.equal(value.coverage,coverage);assert.equal(value.count,1);}
  }
});

test('R6 event time accepts zero and an exact seven-day age but refuses future older or invalid clocks',()=>{
  validateWebObservation(event({observed_at:0}),options({now:0}));validateWebObservation(event({observed_at:0}),options({now:7*DAY}));
  validateWebObservation(event({observed_at:NOW-7*DAY}),options());
  invalidTime(()=>validateWebObservation(event({observed_at:NOW+1}),options()));invalidTime(()=>validateWebObservation(event({observed_at:NOW-7*DAY-1}),options()));
  for(const value of [undefined,null,-1,-0,0.5,NaN,Infinity,Number.MAX_SAFE_INTEGER+1]) {
    invalid(()=>validateWebObservation(event({observed_at:value}),options()));invalid(()=>validateWebObservation(event(),options({now:value})));
  }
});

test('R6 kind code and source are exact pairs with fixed route classes and registered token grammar',()=>{
  for(const changes of [{kind:'app.membership_denied',code:'INSUFFICIENT_PERMISSION'},{source_kind:'access_edge'},{kind:'auth_failure',code:'AUTH_REQUIRED'},{code:'synthetic free reason'},{route_class:'/login'},{route_class:'admin'},{coverage:'estimated'},{app_id:'App'},{app_id:'a'.repeat(97)},{boundary_id:'../boundary'},{environment:'synthetic/path'}])invalid(()=>validateWebObservation(event(changes),options()));
  for(const route_class of ['browser','api','webhook','mobile','health','medical_callback','unknown'])validateWebObservation(event({route_class}),options());
});

test('R6 raw input rejects UTF8 errors BOM duplicate escaped keys depth size accessors and nonASCII without executing code',()=>{
  const text=JSON.stringify(event()),bytes=new TextEncoder().encode(text);assert.equal(validateWebObservation(text,options()).event_id,event().event_id);assert.equal(validateWebObservation(bytes,options()).event_id,event().event_id);
  for(const value of [text.replace('{','{"count":1,'),text.replace('{','{"co\\u0075nt":1,'),'\ufeff'+text,new Uint8Array([0xef,0xbb,0xbf,...bytes]),new Uint8Array([255]),new Uint8Array([0xc0,0xaf]),text+' trailing','[]','null',' '.repeat(16385),'['.repeat(9)+'0'+']'.repeat(9)])invalid(()=>validateWebObservation(value,options()));
  let invoked=false;const value=event();Object.defineProperty(value,'kind',{enumerable:true,get(){invoked=true;return 'app.auth_required';}});invalid(()=>validateWebObservation(value,options()));assert.equal(invoked,false);
  invalid(()=>validateWebObservation({...event(),toJSON(){invoked=true;return event();}},options()));assert.equal(invoked,false);
  invalid(()=>validateWebObservation(Object.assign(Object.create({synthetic:true}),event()),options()));invalid(()=>validateWebObservation(event({app_id:'非ASCII'}),options()));
});

test('R6 read query has exact limit and cursor shape with no tenant permission or raw offset defaults',()=>{
  const empty=query();assert.equal(validateWebQuery(empty),empty);validateWebQuery(query({limit:1,before:{received_at:0,event_id:event().event_id}}));
  for(const key of Object.keys(query())){const value=query();delete value[key];invalid(()=>validateWebQuery(value));}
  for(const limit of [0,-0,-1,0.5,101,Number.MAX_SAFE_INTEGER+1,'10'])invalid(()=>validateWebQuery(query({limit})));
  for(const before of [{},{received_at:0},{event_id:event().event_id},{received_at:-0,event_id:event().event_id},{received_at:0,event_id:'invalid'},{received_at:0,event_id:event().event_id,extra:true},0])invalid(()=>validateWebQuery(query({before})));
  invalid(()=>validateWebQuery({...query(),tenant:'tenant-a'}));invalid(()=>validateWebQuery({...query(),offset:1}));
  assert.equal(validateWebQuery(JSON.stringify(query())).limit,100);
});

test('R6 independently generated Python HMAC vectors verify exact raw bytes and preserve same-event raw body differences',async()=>{
  assert.deepEqual(JSON.parse(fixture.vectors[0].raw_json),JSON.parse(fixture.vectors[1].raw_json));assert.notEqual(fixture.vectors[0].body_sha256,fixture.vectors[1].body_sha256);
  for(const vector of fixture.vectors) {
    const auth=await verifyWebRequest(request(vector),raw(vector),authOptions());
    assert.deepEqual(auth,{producer:fixture.producer_id,key:fixture.key_id,nonce:vector.headers['x-sdc-web-nonce'],signedAt:NOW,bodyHash:vector.body_sha256,requestHash:vector.request_sha256});
    assert.equal(await digest(raw(vector)),vector.body_sha256);assert.equal(await digest(vector.signed_ascii),vector.request_sha256);
  }
  // Same-ID different bytes must be a storage conflict; this cryptographic helper does not persist receipts.
});

test('R6 canonical domain is exact ASCII with POST fixed path producer key nonce and raw digest and no final LF',()=>{
  const vector=first,text=webCanonical(fixture.audience,vector.path,fixture.producer_id,fixture.key_id,vector.headers['x-sdc-web-time'],vector.headers['x-sdc-web-nonce'],vector.body_sha256);
  assert.equal(text,vector.signed_ascii);assert.ok(text.startsWith('SDC-WEB-HMAC-v1\n'));assert.equal(text.endsWith('\n'),false);assert.match(text,/^[\x20-\x7e\n]+$/);
});

test('R6 HMAC refuses path method audience producer key nonce time and body tampering',async()=>{
  for(const path of ['/v1/events','/v2/heartbeats','/v2/web/observations/other','/v2/web/observations?synthetic=1','/v2/web/observations#synthetic'])await unauthenticated(verifyWebRequest(request(first,{path}),raw(first),authOptions()));
  await unauthenticated(verifyWebRequest(request(first,{method:'GET'}),raw(first),authOptions()));
  for(const [header,value]of Object.entries({'x-sdc-web-producer':'77777777-7777-4777-8777-777777777777','x-sdc-web-key-id':'77777777-7777-4777-8777-777777777777','x-sdc-web-time':String(NOW/1000-1),'x-sdc-web-nonce':'c3'.repeat(16)}))await unauthenticated(verifyWebRequest(request(first,{headers:{[header]:value}}),raw(first),authOptions()));
  await unauthenticated(verifyWebRequest(request(),raw(first),authOptions({audience:'sdc:web:other'})));
  await unauthenticated(verifyWebRequest(request(),new TextEncoder().encode(first.raw_json+' '),authOptions()));
});

test('R6 HMAC has no missing credential fallback and rejects malformed headers secrets clocks and raw input',async()=>{
  for(const header of Object.keys(first.headers)) {const req=request();req.headers.delete(header);await unauthenticated(verifyWebRequest(req,raw(first),authOptions()));}
  for(const headers of [{'x-sdc-web-time':'1e9'},{'x-sdc-web-time':'012345678'},{'x-sdc-web-nonce':'A'.repeat(32)},{'x-sdc-web-signature':'A'.repeat(64)},{'x-sdc-web-signature':'a'.repeat(63)}])await unauthenticated(verifyWebRequest(request(first,{headers}),raw(first),authOptions()));
  for(const changes of [{secret:undefined},{secret:fixture.secret.toUpperCase()},{secret:'bad'},{producerId:'invalid'},{keyId:'invalid'},{audience:'https://synthetic.invalid'},{now:NaN},{now:-0}])await unauthenticated(verifyWebRequest(request(),raw(first),authOptions(changes)));
  for(const value of [first.raw_json,new Uint8Array(0),new Uint8Array(16385)])await unauthenticated(verifyWebRequest(request(),value,authOptions()));
});

test('R6 transport timestamp accepts an exact five-minute skew and refuses one millisecond more',async()=>{
  for(const delta of [-300000,300000])assert.equal((await verifyWebRequest(request(),raw(first),authOptions({now:NOW+delta}))).signedAt,NOW);
  for(const delta of [-300001,300001])await unauthenticated(verifyWebRequest(request(),raw(first),authOptions({now:NOW+delta})));
});

test('R6 transport cannot replay an R0 or R1 signature even with identical known key and event bytes',async()=>{
  const time=first.headers['x-sdc-web-time'],nonce=first.headers['x-sdc-web-nonce'];
  const prior=[v1Canonical(fixture.producer_id,time,nonce,first.body_sha256),fleetCanonical(fixture.audience,first.path,fixture.producer_id,fixture.key_id,time,nonce,first.body_sha256)];
  for(const text of prior) {
    const signature=await hmac(fixture.secret,text);assert.notEqual(signature,first.signature);
    await unauthenticated(verifyWebRequest(request(first,{headers:{'x-sdc-web-signature':signature}}),raw(first),authOptions()));
  }
});

test('R6 machine schema has closed fifteen-field event eight-field capability and query with all references resolved',()=>{
  const path=new URL('../contracts/web/observation.schema.json',import.meta.url),schema=JSON.parse(readFileSync(path,'utf8'));
  for(const [definition,value]of [[schema,event()],[schema.$defs.expected,fixture.expected],[schema.$defs.query,query()]]) {
    assert.equal(definition.additionalProperties,false);assert.deepEqual([...definition.required].sort(),Object.keys(value).sort());assert.deepEqual([...definition.required].sort(),Object.keys(definition.properties).sort());
  }
  assert.equal(schema.required.length,15);assert.equal(schema.$defs.expected.required.length,8);assert.equal(schema.properties.count.const,1);assert.equal(schema.oneOf.length,6);
  assert.deepEqual(schema.properties.coverage.enum,['unknown','sampled','complete']);assert.equal(schema.$defs.query.properties.limit.maximum,100);
  for(const branch of schema.oneOf)validateWebObservation(event(Object.fromEntries(Object.entries(branch.properties).map(([key,value])=>[key,value.const]))),options({expected:{...fixture.expected,source_kind:branch.properties.source_kind.const}}));
  function visit(value,base) {
    if(!value||typeof value!=='object')return;
    if(value.$ref) {
      const [file,pointer='']=value.$ref.split('#'),url=file?new URL(file,base):base;let target=JSON.parse(readFileSync(url,'utf8'));
      for(const key of pointer.split('/').slice(1))target=target[key.replaceAll('~1','/').replaceAll('~0','~')];assert.notEqual(target,undefined,value.$ref);
    }
    for(const child of Object.values(value))visit(child,base);
  }
  visit(schema,path);
});
