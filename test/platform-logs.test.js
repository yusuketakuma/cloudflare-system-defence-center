import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW } from './support.js';
import { createPlatformLogObserver } from '../fleet/diagnostics/platform-logs.js';
import { platformFault, LIMITS, VERSIONS } from '../fleet/diagnostics/contracts.js';
import ingest, { createIngest } from '../fleet/ingest.js';
import consoleWorker from '../fleet/console.js';
import support from '../fleet/support/broker.js';
import diagnostics from '../fleet/diagnostics/broker.js';

const record=()=>({schema_version:VERSIONS.platformFault,component:'ingest',code:'D1_UNAVAILABLE',bucket_start:NOW});

test('platform log observer emits only a closed immutable fixed-code record',async()=>{
  const seen=[],observer=createPlatformLogObserver(value=>{seen.push(value);});
  assert.deepEqual(await platformFault(observer,{component:'ingest',code:'D1_UNAVAILABLE'},NOW+1234),{state:'delivered'});
  assert.deepEqual(seen,[record()]);assert.ok(Object.isFrozen(seen[0]));
});

test('platform log observer rejects free text, extra fields, unsafe times and canceled sends',async()=>{
  const seen=[],observer=createPlatformLogObserver(value=>{seen.push(value);});
  for(const changes of [{message:'synthetic-secret-canary'},{component:'synthetic-secret-canary'},
    {code:'synthetic-secret-canary'},{bucket_start:NOW+1},{bucket_start:-600000},{bucket_start:NaN},
    {schema_version:'untrusted'},{bucket_start:'0'}])assert.equal(await observer({...record(),...changes}),false);
  const controller=new AbortController();controller.abort();
  assert.equal(await observer(record(),{signal:controller.signal}),false);
  assert.equal(seen.length,0);
});

test('platform log observer keeps logging rejection and failure isolated from the error response',async()=>{
  for(const write of [()=>false,()=>{throw Error('synthetic-secret-canary');},async()=>{throw Error('synthetic-secret-canary');}])
    assert.deepEqual(await platformFault(createPlatformLogObserver(write),{component:'ingest',code:'D1_UNAVAILABLE'},NOW),{state:'unavailable'});
});

test('default Workers emit fixed platform faults on native logs only when diagnostics are enabled',async t=>{
  const seen=[];t.mock.method(console,'error',value=>{seen.push(value);});
  const env={ENVIRONMENT:'synthetic',AUDIENCE:'sdc:synthetic',INGEST_HOST:'ingest.invalid',
    CONSOLE_HOST:'console.invalid',SUPPORT_HOST:'support.invalid',REALM_EPOCH:'synthetic-log-realm',
    SUPPORT_ENABLED:'true',RELEASE_ENABLED:'true',SUPPORT_TRANSFER_ENABLED:'true',DIAGNOSTICS_ENABLED:'true'};
  // Missing D1 exercises each deployed default handler, before identity or secrets can be read.
  const cases=[
    [ingest,'ingest','https://ingest.invalid/v2/heartbeats','POST'],
    [consoleWorker,'console','https://console.invalid/','GET'],
    [support,'support','https://support.invalid/v2/support/requests/poll','POST'],
    [diagnostics,'diagnostics','https://support.invalid/v2/diagnostics/events/report','POST'],
    [support,'diagnostics','https://support.invalid/v2/diagnostics/events/report','POST'],
    [support,'support','https://support.invalid/v2/releases/trust','POST'],
    [support,'support','https://support.invalid/v2/releases/apply/registration/current','POST'],
    [support,'support','https://support.invalid/v2/support/transfers/poll','POST'],
    [support,'support','https://support.invalid/v2/support/configurations/requests/poll','POST'],
  ];
  for(const [worker,component,url,method] of cases) {
    seen.length=0;
    const response=await worker.fetch(new Request(url,{method}),env);
    assert.equal(response.status,503);assert.equal(seen.length,1);
    assert.deepEqual(Object.keys(seen[0]).sort(),['bucket_start','code','component','schema_version']);
    assert.equal(seen[0].component,component);assert.equal(seen[0].code,'CONFIG_UNAVAILABLE');
    assert.equal(seen[0].bucket_start%LIMITS.bucket_ms,0);
    assert.deepEqual(Object.keys(await response.json()).sort(),['code','request_id']);
    seen.length=0;
    await worker.fetch(new Request(url,{method}),{...env,DIAGNOSTICS_ENABLED:'false'});
    assert.equal(seen.length,0);
  }
});

test('default scheduled handlers emit one fixed fault even when the first D1 read fails',async t=>{
  const seen=[];t.mock.method(console,'error',value=>{seen.push(value);});
  const failure=new Error('synthetic-secret-canary');
  const env={ENVIRONMENT:'synthetic',AUDIENCE:'sdc:synthetic',SUPPORT_ARTIFACTS:{},
    FLEET_DB:{prepare(){throw failure;}},DIAGNOSTICS_ENABLED:'true'};
  for(const worker of [ingest,support]) {
    seen.length=0;
    await assert.rejects(worker.scheduled({},env),error=>error===failure);
    assert.equal(seen.length,1);assert.equal(seen[0].component,'retention');
    assert.equal(seen[0].code,'UNEXPECTED');assert.equal(JSON.stringify(seen).includes(failure.message),false);
    seen.length=0;
    await assert.rejects(worker.scheduled({},{...env,DIAGNOSTICS_ENABLED:'false'}),error=>error===failure);
    assert.equal(seen.length,0);
  }
});

test('factory callers can still leave the platform observer unconfigured explicitly',async t=>{
  const seen=[];t.mock.method(console,'error',value=>{seen.push(value);});
  const response=await createIngest(()=>NOW,undefined,{observer:null}).fetch(
    new Request('https://ingest.invalid/v2/heartbeats',{method:'POST'}),
    {INGEST_HOST:'ingest.invalid',DIAGNOSTICS_ENABLED:'true'});
  assert.equal(response.status,503);assert.equal(seen.length,0);
});
