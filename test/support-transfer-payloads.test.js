import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { TRANSFER_PAYLOADS, PAYLOAD_LIMITS, FINDING_CODES, RECOMMENDATION_CODES, validateTransferPayload, transferPayloadRegistration, manifestRegistration } from '../fleet/support/transfer-payloads.js';
import { validateArtifactManifest } from '../fleet/support/transfer-contracts.js';
import { COMPONENTS, STAGES, CODES, SEVERITIES } from '../fleet/diagnostics/contracts.js';

const schema=JSON.parse(readFileSync(new URL('../contracts/support/transfer-payload.schema.json',import.meta.url),'utf8'));
const fixture=JSON.parse(readFileSync(new URL('../contracts/support/transfer-payload-vectors.json',import.meta.url),'utf8'));
const encode=text=>new TextEncoder().encode(text);
const run=(entry,changes={})=>validateTransferPayload(encode(entry.text),{dataType:entry.data_type,payloadSchema:entry.payload_schema,caseId:fixture.case_id,now:fixture.now,...changes});
const rejects=fn=>assert.throws(fn,e=>e.status===400&&e.code==='SUPPORT_INVALID_TRANSFER_PAYLOAD');

test('R4c payload vectors: every positive is accepted as raw bytes and every negative or raw negative is refused',()=>{
  assert.equal(fixture.positive.length,6);assert.equal(fixture.negative.length,18);assert.equal(fixture.raw_negative.length,4);
  for(const entry of fixture.positive){const r=run(entry);assert.equal(r.size,encode(entry.text).byteLength,entry.name);assert.equal(r.value.schema_version,entry.payload_schema);}
  for(const entry of [...fixture.negative,...fixture.raw_negative])rejects(()=>run(entry));
});

test('R4c payload registry is closed, static and unregistered until the owning product registers producers',()=>{
  assert.deepEqual(schema['x-registry'],JSON.parse(JSON.stringify(TRANSFER_PAYLOADS)));assert.deepEqual(schema['x-limits'],JSON.parse(JSON.stringify(PAYLOAD_LIMITS)));
  assert.ok(TRANSFER_PAYLOADS.every(r=>r.registered===false&&Object.isFrozen(r)));
  assert.deepEqual(TRANSFER_PAYLOADS.map(r=>[r.data_type,r.direction,r.max_bytes]),[['diagnostic_report','device_to_central',1048576],['config_excerpt','device_to_central',16384],['diagnostic_report','central_to_device',16384]]);
  rejects(()=>transferPayloadRegistration('config_excerpt','sdc.support.review-summary.v1'));
  rejects(()=>transferPayloadRegistration('diagnostic_report','sdc.support.anything.v1'));
});

test('R4c payload enums reuse the fixed ERR vocabulary and the schema mirrors the runtime',()=>{
  const e=schema.$defs.ReportEvent.properties;
  assert.deepEqual(e.component.enum,COMPONENTS);assert.deepEqual(e.stage.enum,STAGES);assert.deepEqual(e.code.enum,CODES);assert.deepEqual(e.severity.enum,SEVERITIES);
  assert.deepEqual(schema.$defs.ReviewSummary.properties.recommendations.items.enum,RECOMMENDATION_CODES);assert.deepEqual(FINDING_CODES,CODES);
  (function closed(v){if(!v||typeof v!=='object')return;if(v.type==='object'){assert.equal(v.additionalProperties,false);assert.deepEqual([...v.required].sort(),Object.keys(v.properties).sort());}Object.values(v).forEach(closed);})(schema);
  assert.doesNotMatch(JSON.stringify(fixture),/PRIVATE KEY|password|Bearer /);
});

test('R4c payload size, case, clock and type boundaries hold at the exact limits',()=>{
  const report=fixture.positive.find(v=>v.name==='Report'),value=JSON.parse(report.text);
  const event={component:'notification',stage:'shutdown',code:'INTEGRITY_FAILURE',severity:'critical',observed_at:fixture.now,count:PAYLOAD_LIMITS.event_count_max,duration_ms:PAYLOAD_LIMITS.duration_max_ms};
  const big={...value,events:Array.from({length:PAYLOAD_LIMITS.report_events},()=>event)},text=JSON.stringify(big);
  assert.ok(encode(text).byteLength<=1048576);assert.equal(run({...report,text}).value.events.length,4096);
  rejects(()=>run({...report,text:JSON.stringify({...big,events:[...big.events,event]})}));
  rejects(()=>run({...report,text:' '.repeat(1048577-report.text.length)+report.text}));
  rejects(()=>run(report,{caseId:'00000000-0000-4000-8000-000000000009'}));
  assert.equal(run({...report,text:JSON.stringify({...value,events:[{...event,observed_at:fixture.now+300000}]})}).value.events.length,1);
  const excerpt=fixture.positive.find(v=>v.name==='Excerpt');rejects(()=>run({...excerpt,text:excerpt.text+' '.repeat(16384)}));
  rejects(()=>validateTransferPayload(report.text,{dataType:report.data_type,payloadSchema:report.payload_schema,caseId:fixture.case_id,now:fixture.now}));
  const deep=JSON.stringify({...value,events:[[[[[[[[[1]]]]]]]]]});rejects(()=>run({...report,text:deep}));
  rejects(()=>run({...report,text:report.text.replace('"count":2','"count":2e0')}));
});

test('R4c payload registry projects onto the frozen artifact-manifest registration contract',()=>{
  const scope={tenant:'tenant-a',installation:'installation-a',device_id:'00000000-0000-4000-8000-000000000002',environment:'synthetic',case_id:fixture.case_id};
  for(const row of TRANSFER_PAYLOADS) {
    const manifest={schema_version:'sdc.support.artifact-manifest.v1',artifact_id:'00000000-0000-4000-8000-000000000003',data_type:row.data_type,payload_schema:row.payload_schema,
      generator_id:row.generator_id,recipient_id:row.recipient_id,...scope,sha256:'a'.repeat(64),size:row.max_bytes,created_at:fixture.now,expires_at:fixture.now+86400000,
      state:'prepared',content_type:'application/json',encoding:'utf-8',compression:'none'};
    assert.equal(validateArtifactManifest(manifest,{now:fixture.now,expected:scope,registration:manifestRegistration(row)}).payload_schema,row.payload_schema);
    assert.throws(()=>validateArtifactManifest({...manifest,size:row.max_bytes+1},{now:fixture.now,expected:scope,registration:manifestRegistration(row)}));
  }
});
