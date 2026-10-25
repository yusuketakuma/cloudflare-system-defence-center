import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { validateArtifactManifest, validateTransferDescriptor, assertSameTransfer } from '../fleet/support/transfer-contracts.js';

// Synthetic registration fixtures only; no production provider, recipient or payload is installed.
const NOW=1792663200000,DAY=86400000,HEX='a'.repeat(64),UUID='11111111-1111-4111-8111-111111111111';
const target={tenant:'tenant-a',installation:'installation-a',device_id:'22222222-2222-4222-8222-222222222222',environment:'synthetic',case_id:'33333333-3333-4333-8333-333333333333'};
const registration=(overrides={})=>({data_type:'diagnostic_report',payload_schema:'synthetic.diagnostic-report.v1',generator_id:'synthetic.generator.v1',recipient_id:'synthetic.central.v1',max_bytes:1048576,...overrides});
const manifest=(overrides={})=>({schema_version:'sdc.support.artifact-manifest.v1',artifact_id:UUID,...registration(),...target,sha256:HEX,size:1024,created_at:NOW-1000,expires_at:NOW-1000+7*DAY,state:'prepared',content_type:'application/json',encoding:'utf-8',compression:'none',...overrides});
const artifact=(overrides={})=>{const value=manifest(overrides);delete value.max_bytes;return value;};
const options=(overrides={})=>({now:NOW,expected:{...target},registration:registration(),...overrides});
const transfer=(overrides={})=>({schema_version:'sdc.support.transfer.v1',transfer_id:'44444444-4444-4444-8444-444444444444',artifact_id:UUID,...target,direction:'device_to_central',sha256:HEX,size:1024,created_at:NOW,expires_at:NOW+1800000,attempts:0,max_attempts:4,state:'prepared',...overrides});
const transferOptions=(overrides={})=>({now:NOW,manifest:artifact(),expected:{...target,direction:'device_to_central'},...overrides});
const invalid=fn=>assert.throws(fn,error=>error.status===400&&error.code==='SUPPORT_INVALID_TRANSFER_CONTRACT');
const conflict=fn=>assert.throws(fn,error=>error.status===409&&error.code==='SUPPORT_TRANSFER_CONFLICT');

test('R4c pure metadata requires independent registered type generator recipient and complete expected scope',()=>{
  const value=artifact(),descriptor=transfer();assert.equal(validateArtifactManifest(value,options()),value);
  assert.equal(validateTransferDescriptor(descriptor,transferOptions()),descriptor);
  for(const opts of [undefined,{},options({registration:undefined}),options({expected:undefined}),options({now:undefined}),options({registration:JSON.stringify(registration())}),options({expected:JSON.stringify(target)})])invalid(()=>validateArtifactManifest(value,opts));
  for(const opts of [undefined,{},transferOptions({manifest:undefined}),transferOptions({expected:undefined}),transferOptions({now:undefined})])invalid(()=>validateTransferDescriptor(descriptor,opts));
});

test('R4c manifest is closed and excludes free patient-like fields original names paths URLs and object keys',()=>{
  for(const key of Object.keys(artifact())){const v=artifact();delete v[key];invalid(()=>validateArtifactManifest(v,options()));}
  for(const field of ['patient_name','patient_id','secret','raw_log','original_filename','filename','path','url','r2_key','bucket','body','payload'])invalid(()=>validateArtifactManifest({...artifact(),[field]:'synthetic-not-collected'},options()));
  for(const change of [{schema_version:'sdc.support.operation.v1'},{data_type:'arbitrary_file'},{content_type:'application/pdf'},{encoding:'UTF-16'},{encoding:'UTF-8'},{compression:'gzip'},{state:'applied'}])invalid(()=>validateArtifactManifest(artifact(change),options()));
});

test('R4c metadata accepts strict UTF8 JSON and rejects duplicate escaped keys BOM invalid encoding and excessive depth',()=>{
  const text=JSON.stringify(artifact()),bytes=new TextEncoder().encode(text);
  assert.equal(validateArtifactManifest(text,options()).artifact_id,UUID);assert.equal(validateArtifactManifest(bytes,options()).artifact_id,UUID);
  for(const raw of [text.replace('{','{"artifact_id":"'+UUID+'",'),text.replace('{','{"artif\\u0061ct_id":"'+UUID+'",'),'\ufeff'+text,new Uint8Array([0xef,0xbb,0xbf,...bytes]),new Uint8Array([0xff]),new Uint8Array([0xc0,0xaf]),new Uint8Array([0xff,0xfe,123,0]),text+' trailing','[]','null',' '.repeat(16385),'{"nested":'+ '['.repeat(9)+'0'+']'.repeat(9)+'}'])invalid(()=>validateArtifactManifest(raw,options()));
});

test('R4c metadata never invokes accessors serializers custom prototypes or ambiguous numbers',()=>{
  let invoked=false;const getter=artifact();Object.defineProperty(getter,'generator_id',{enumerable:true,get(){invoked=true;return 'synthetic.generator.v1';}});
  invalid(()=>validateArtifactManifest(getter,options()));assert.equal(invoked,false);
  invalid(()=>validateArtifactManifest({...artifact(),toJSON(){invoked=true;return artifact();}},options()));assert.equal(invoked,false);
  invalid(()=>validateArtifactManifest(Object.assign(Object.create({synthetic:true}),artifact()),options()));
  for(const size of [0,-0,-1,1.5,NaN,Infinity,Number.MAX_SAFE_INTEGER+1])invalid(()=>validateArtifactManifest(artifact({size}),options()));
});

test('R4c generator schema and recipient tokens must match independent registration rather than shape alone',()=>{
  for(const field of ['payload_schema','generator_id','recipient_id']) {
    invalid(()=>validateArtifactManifest(artifact({[field]:'synthetic.unregistered.v1'}),options()));
    for(const value of ['../synthetic','https://synthetic.invalid','synthetic/name','synthetic token','非ASCII','a'.repeat(97)])invalid(()=>validateArtifactManifest(artifact({[field]:value}),options({registration:registration({[field]:value})})));
  }
  invalid(()=>validateArtifactManifest(artifact(),options({registration:registration({data_type:'config_excerpt'})})));
  for(const entry of [null,[],{...registration(),extra:true},{...registration(),max_bytes:0},{...registration(),max_bytes:1048577},{...registration(),max_bytes:Number.MAX_SAFE_INTEGER+1}])invalid(()=>validateArtifactManifest(artifact(),options({registration:entry})));
  const missing=registration();delete missing.recipient_id;invalid(()=>validateArtifactManifest(artifact(),options({registration:missing})));
});

test('R4c diagnostic report size cap and smaller registered budgets are enforced at exact byte boundaries',()=>{
  validateArtifactManifest(artifact({size:1048576}),options());invalid(()=>validateArtifactManifest(artifact({size:1048577}),options()));
  validateArtifactManifest(artifact({size:512}),options({registration:registration({max_bytes:512})}));invalid(()=>validateArtifactManifest(artifact({size:513}),options({registration:registration({max_bytes:512})})));
  validateArtifactManifest(artifact({size:1}),options({registration:registration({max_bytes:1})}));
});

test('R4c safe configuration excerpt has its own 16KiB cap without full settings or secret replacement fields',()=>{
  const registered=registration({data_type:'config_excerpt',payload_schema:'synthetic.config-excerpt.v1',max_bytes:16384});
  const value=artifact({data_type:registered.data_type,payload_schema:registered.payload_schema,size:16384});validateArtifactManifest(value,options({registration:registered}));
  invalid(()=>validateArtifactManifest({...value,size:16385},options({registration:registered})));
  invalid(()=>validateArtifactManifest(value,options({registration:{...registered,max_bytes:16385}})));
  invalid(()=>validateArtifactManifest({...value,configuration:{synthetic:'not-sent'}},options({registration:registered})));
});

test('R4c manifest requires exact tenant installation device environment and case without scope defaults',()=>{
  for(const [key,value]of Object.entries({tenant:'tenant-b',installation:'installation-b',device_id:'55555555-5555-4555-8555-555555555555',environment:'other',case_id:'66666666-6666-4666-8666-666666666666'}))invalid(()=>validateArtifactManifest(artifact({[key]:value}),options()));
  for(const key of Object.keys(target)){const expected={...target};delete expected[key];invalid(()=>validateArtifactManifest(artifact(),options({expected})));}
  invalid(()=>validateArtifactManifest(artifact(),options({expected:{...target,direction:'device_to_central'}})));
  for(const change of [{tenant:'../tenant-a'},{installation:'tenant/a'},{device_id:UUID.replace('-4111-','-1111-')},{case_id:'not-a-uuid'},{environment:'synthetic/path'},{artifact_id:'AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA'},{sha256:'A'.repeat(64)},{sha256:'bad'}])invalid(()=>validateArtifactManifest(artifact(change),options()));
});

test('R4c manifest lifetime is at most seven days with explicit historical expiry and no future creation bypass',()=>{
  const value=artifact();validateArtifactManifest({...value,created_at:0,expires_at:7*DAY},options({now:0}));
  for(const change of [{expires_at:value.created_at+7*DAY+1},{expires_at:value.created_at},{created_at:NOW+1},{created_at:-1},{created_at:-0},{expires_at:Number.MAX_SAFE_INTEGER+1}])invalid(()=>validateArtifactManifest({...value,...change},options()));
  invalid(()=>validateArtifactManifest(value,options({now:value.expires_at})));validateArtifactManifest(value,options({now:value.expires_at,allowExpired:true}));
  invalid(()=>validateArtifactManifest(value,options({now:value.created_at-1,allowExpired:true})));
  for(const now of [undefined,NaN,Infinity,-1,-0,0.5])invalid(()=>validateArtifactManifest(value,options({now,allowExpired:true})));
  invalid(()=>validateArtifactManifest(value,options({allowExpired:'true'})));invalid(()=>validateArtifactManifest({...value,allowExpired:true},options()));
});

test('R4c transfer is closed and requires exact six-field expected scope including direction',()=>{
  for(const key of Object.keys(transfer())){const value=transfer();delete value[key];invalid(()=>validateTransferDescriptor(value,transferOptions()));}
  for(const extra of ['url','path','r2_key','recipient','filename','patient_id'])invalid(()=>validateTransferDescriptor({...transfer(),[extra]:'synthetic-not-sent'},transferOptions()));
  for(const [key,value]of Object.entries({tenant:'tenant-b',installation:'installation-b',device_id:'55555555-5555-4555-8555-555555555555',environment:'other',case_id:'66666666-6666-4666-8666-666666666666',direction:'central_to_device'}))invalid(()=>validateTransferDescriptor(transfer({[key]:value}),transferOptions()));
  invalid(()=>validateTransferDescriptor(transfer(),transferOptions({expected:{...target}})));
  invalid(()=>validateTransferDescriptor(transfer(),transferOptions({expected:{...target,direction:'device_to_central',extra:true}})));
  const back=transfer({direction:'central_to_device'});validateTransferDescriptor(back,transferOptions({expected:{...target,direction:'central_to_device'}}));
});

test('R4c transfer binds manifest artifact scope digest size and timestamps without accepting a self-described replacement',()=>{
  for(const [key,value]of Object.entries({artifact_id:'77777777-7777-4777-8777-777777777777',tenant:'tenant-b',installation:'installation-b',device_id:'55555555-5555-4555-8555-555555555555',environment:'other',case_id:'66666666-6666-4666-8666-666666666666',sha256:'b'.repeat(64),size:512}))invalid(()=>validateTransferDescriptor(transfer(),transferOptions({manifest:artifact({[key]:value})})));
  invalid(()=>validateTransferDescriptor(transfer({created_at:NOW-1001}),transferOptions()));
  invalid(()=>validateTransferDescriptor(transfer({expires_at:artifact().expires_at+1}),transferOptions()));
  invalid(()=>validateTransferDescriptor(transfer(),transferOptions({manifest:{...artifact(),url:'https://synthetic.invalid'}})));
  invalid(()=>validateTransferDescriptor(transfer(),transferOptions({manifest:artifact({data_type:'config_excerpt',size:16385})})));
});

test('R4c transfer requires current or explicitly historical time while its manifest cannot be future dated',()=>{
  const value=transfer();invalid(()=>validateTransferDescriptor(value,transferOptions({now:value.expires_at})));
  validateTransferDescriptor(value,transferOptions({now:value.expires_at,allowExpired:true}));
  invalid(()=>validateTransferDescriptor(value,transferOptions({now:value.created_at-1,allowExpired:true})));
  invalid(()=>validateTransferDescriptor(value,transferOptions({now:NOW,manifest:artifact({created_at:NOW+1}),allowExpired:true})));
  invalid(()=>validateTransferDescriptor(value,transferOptions({now:NaN})));invalid(()=>validateTransferDescriptor(value,transferOptions({allowExpired:1})));
});

test('R4c transfer permits initial plus three retries only with monotonic attempts and fixed maximum',()=>{
  for(const attempts of [0,1,2,3,4])validateTransferDescriptor(transfer({attempts}),transferOptions());
  for(const attempts of [-1,-0,0.5,5,Number.MAX_SAFE_INTEGER+1])invalid(()=>validateTransferDescriptor(transfer({attempts}),transferOptions()));
  for(const max_attempts of [0,3,5,'4'])invalid(()=>validateTransferDescriptor(transfer({max_attempts}),transferOptions()));
  const before=transfer({attempts:1}),after=transfer({attempts:2,state:'receiving'});assert.equal(assertSameTransfer(before,after),after);
  conflict(()=>assertSameTransfer(after,before));conflict(()=>assertSameTransfer(before,transfer({attempts:5})));
});

test('R4c same transfer ID fixes every field except state and monotonic attempt count and conflicts are 409',()=>{
  const before=transfer();assert.equal(assertSameTransfer(before,before),before);
  for(const change of [{schema_version:'other'},{transfer_id:'77777777-7777-4777-8777-777777777777'},{artifact_id:'77777777-7777-4777-8777-777777777777'},{tenant:'tenant-b'},{installation:'installation-b'},{device_id:'55555555-5555-4555-8555-555555555555'},{environment:'other'},{case_id:'66666666-6666-4666-8666-666666666666'},{direction:'central_to_device'},{sha256:'b'.repeat(64)},{size:512},{created_at:before.created_at+1},{expires_at:before.expires_at+1},{max_attempts:3},{extra:true}])conflict(()=>assertSameTransfer(before,{...before,...change}));
  assert.equal(assertSameTransfer(before,JSON.stringify(before)).transfer_id,before.transfer_id);
});

test('R4c terminal snapshots cannot resurrect availability and this helper does not advance a state machine',()=>{
  for(const state of ['expired','revoked','deleted','rejected']) {
    const previous=transfer({state,attempts:4});
    for(const resumed of ['prepared','receiving','staged','validated','available','reconciling'])conflict(()=>assertSameTransfer(previous,{...previous,state:resumed}));
    assert.equal(assertSameTransfer(previous,{...previous}).state,state);
  }
  const previous=transfer(),next={...previous,state:'validated'};assert.equal(assertSameTransfer(previous,next),next);
  // Transition authorization, writer terminality and deletion proofs belong to the future DB/CAS owner.
  assert.equal(previous.state,'prepared');
});

test('R4c machine schemas keep metadata registration transfer and expected scope closed with matching bounds',()=>{
  const path=new URL('../contracts/support/artifact-manifest.schema.json',import.meta.url),schema=JSON.parse(readFileSync(path,'utf8'));
  for(const [definition,value]of [[schema,artifact()],[schema.$defs.transfer,transfer()],[schema.$defs.registration,registration()],[schema.$defs.expected_scope,target]]) {
    assert.equal(definition.additionalProperties,false);assert.deepEqual([...definition.required].sort(),Object.keys(value).sort());assert.deepEqual([...definition.required].sort(),Object.keys(definition.properties).sort());
  }
  assert.equal(schema.properties.schema_version.const,'sdc.support.artifact-manifest.v1');assert.equal(schema.$defs.transfer.properties.schema_version.const,'sdc.support.transfer.v1');
  assert.equal(schema.properties.size.maximum,1048576);assert.equal(schema.allOf[0].then.properties.size.maximum,16384);
  assert.equal(schema.$defs.registration.allOf[0].then.properties.max_bytes.maximum,16384);
  assert.deepEqual(schema.$defs.transfer.properties.attempts,{type:'integer',minimum:0,maximum:4});assert.equal(schema.$defs.transfer.properties.max_attempts.const,4);
  for(const state of schema.$defs.state.enum){validateArtifactManifest(artifact({state}),options());validateTransferDescriptor(transfer({state}),transferOptions());}
  function visit(value,base) {
    if(!value||typeof value!=='object')return;
    if(value.$ref) {
      const [file,pointer='']=value.$ref.split('#'),url=file?new URL(file,base):base;
      let target=JSON.parse(readFileSync(url,'utf8'));
      for(const key of pointer.split('/').slice(1))target=target[key.replaceAll('~1','/').replaceAll('~0','~')];assert.notEqual(target,undefined,value.$ref);
    }
    for(const child of Object.values(value))visit(child,base);
  }
  visit(schema,path);
});
