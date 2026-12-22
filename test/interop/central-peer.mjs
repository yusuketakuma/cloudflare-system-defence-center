import { fleetDatabase, fleetEnv, NOW, accessFixture } from '../support.js';
import { createIngest } from '../../fleet/ingest.js';
import { createConsole } from '../../fleet/console.js';
import { csrfToken } from '../../fleet/access.js';
import { uuid } from '../../fleet/crypto.js';
import { strictJSON, exactFields } from '../../src/security.js';

const MAX_LINE=65536,ORIGIN='https://ingest.invalid';
const ENDPOINT={origin:ORIGIN,audience:'sdc:synthetic',environment:'synthetic'};
const FAILURE={error:'INTEROP_PEER_FAILED'};
const PATHS=new Set(['/v2/enrollments/claim','/v2/enrollments/status','/v2/enrollments/confirm',
  '/v2/heartbeats','/v2/device/suspend','/v2/keys/prepare','/v2/keys/commit','/v2/keys/status',
  '/v2/inventory/pages','/v2/provisioning/status','/v2/provisioning/ack','/v2/device/telemetry']);
const HEADERS=new Set(['accept','content-type','content-length','content-encoding','user-agent','range',
  'x-sdc-device','x-sdc-key-id','x-sdc-time','x-sdc-nonce','x-sdc-signature']);
const TABLES=['enrollments','devices','device_credentials','ingest_receipts','heartbeat_transitions',
  'nonces','audit_events','inventory_snapshots','inventory_pages','device_telemetry_reports','device_telemetry_metrics','device_telemetry_activity'];
const check=value=>{if(!value)throw new Error('INTEROP_PEER_FAILED');};
let state=null,now=NOW;

async function admin(path,body) {
  const {env,access,console:worker}=state;
  const token=await access.token({exp:Math.floor(now/1000)+3600,nbf:Math.floor(now/1000)-1});
  const response=await worker.fetch(new Request('https://console.invalid'+path,{method:'POST',
    headers:{'content-type':'application/json',origin:'https://console.invalid','cf-access-jwt-assertion':token},
    body:JSON.stringify({...body,csrf:await csrfToken(env,{issuer:env.ACCESS_ISSUER,subject:'synthetic-owner'},now)})}),env);
  check(response.ok);
  return response.json();
}

async function dispatch(message) {
  check(message&&typeof message==='object'&&!Array.isArray(message));
  if(message.op==='init') {
    exactFields(message,['op']);check(state===null);
    const db=fleetDatabase(),env=fleetEnv(db);db.clock=()=>now;
    try {
      const access=await accessFixture(env,now);
      state={db,env,access,ingest:createIngest(()=>now),console:createConsole(()=>now,access.fetcher)};
    } catch(error){db.close();throw error;}
    return {now_ms:now,endpoint:ENDPOINT};
  }
  check(state!==null);
  if(message.op==='enroll') {
    exactFields(message,['op']);
    return admin('/admin/v1/enrollments',{alias:'Synthetic interoperability Mac'});
  }
  if(message.op==='approve') {
    exactFields(message,['op','enrollment_id']);check(uuid(message.enrollment_id));
    const row=state.db.sqlite.prepare("SELECT fingerprint FROM enrollments WHERE tenant_id='self' AND enrollment_id=?").get(message.enrollment_id);
    check(typeof row?.fingerprint==='string');
    return admin('/admin/v1/enrollments/approve',{enrollment_id:message.enrollment_id,fingerprint:row.fingerprint.slice(0,16)});
  }
  if(message.op==='request') {
    exactFields(message,['op','url','method','headers','body_base64']);
    check(typeof message.url==='string'&&typeof message.method==='string'
      &&typeof message.body_base64==='string'&&message.body_base64.length<=MAX_LINE);
    const bytes=Buffer.from(message.body_base64,'base64');
    check(bytes.length<=MAX_LINE&&bytes.toString('base64')===message.body_base64);
    const url=new URL(message.url);
    check(url.origin===ORIGIN&&PATHS.has(url.pathname)&&message.url===ORIGIN+url.pathname);
    check(message.headers&&typeof message.headers==='object'&&!Array.isArray(message.headers));
    const headers=new Headers();
    for(const [name,value] of Object.entries(message.headers)) {
      check(HEADERS.has(name.toLowerCase())&&typeof value==='string'&&!headers.has(name));
      headers.set(name,value);
    }
    const body=bytes.length===0&&['GET','HEAD'].includes(message.method)?undefined:bytes;
    const response=await state.ingest.fetch(new Request(message.url,{method:message.method,headers,body}),state.env);
    return {status:response.status,headers:Object.fromEntries(response.headers),
      body_base64:Buffer.from(await response.arrayBuffer()).toString('base64')};
  }
  if(message.op==='fail-next') {
    exactFields(message,['op','kind']);check(message.kind==='commit');
    state.db.failSQL=/INSERT INTO request_commits/;
    return {armed:true};
  }
  if(message.op==='inspect') {
    exactFields(message,['op']);
    const db=state.db.sqlite;
    return {now_ms:now,
      counts:Object.fromEntries(TABLES.map(table=>[table,db.prepare('SELECT count(*) AS n FROM '+table).get().n])),
      enrollments:db.prepare('SELECT enrollment_id,state FROM enrollments ORDER BY enrollment_id').all(),
      devices:db.prepare('SELECT device_id,state,highest_sequence,last_contact_at,last_observed_at,observation_status,policy_epoch FROM devices ORDER BY device_id').all(),
      observations:db.prepare('SELECT snapshot FROM devices ORDER BY device_id').all().map(row=>{
        const snapshot=row.snapshot===null?null:strictJSON(row.snapshot);
        return {installed_commit:snapshot?.installed?.mcs_commit??null,loaded_commit:snapshot?.runtime?.loaded_commit??null,
          mode:snapshot?.runtime?.mode??null,process:snapshot?.runtime?.mcs_process??null};
      }),
      credentials:db.prepare('SELECT status,generation FROM device_credentials ORDER BY generation,status').all(),
      telemetry:{reports:db.prepare('SELECT report_id,sequence,observed_at,sections FROM device_telemetry_reports ORDER BY received_at,report_id').all().map(row=>({
        report_id:row.report_id,sequence:row.sequence,observed_at:row.observed_at,sections:strictJSON(row.sections)})),
        metrics:db.prepare('SELECT errors_total,disk_free_mb,semantic_pending,installed_commit,health_overall,run_status FROM device_telemetry_metrics').all(),
        activity:db.prepare('SELECT first_received_at,last_received_at,last_report_id FROM device_telemetry_activity').all()}};
  }
  if(message.op==='advance') {
    exactFields(message,['op','milliseconds']);
    check(Number.isSafeInteger(message.milliseconds)&&message.milliseconds>=0&&message.milliseconds<=600000
      &&now+message.milliseconds<=NOW+86400000);
    now+=message.milliseconds;
    return {now_ms:now};
  }
  throw new Error('INTEROP_PEER_FAILED');
}

async function respond(bytes) {
  let value;
  try {check(bytes!==null);value=await dispatch(strictJSON(new TextDecoder('utf-8',{fatal:true}).decode(bytes)));}
  catch {value=FAILURE;}
  await new Promise(resolve=>process.stdout.write(JSON.stringify(value)+'\n',resolve));
}

// Bound buffering before parsing so an unterminated input line cannot grow without limit.
const line=Buffer.alloc(MAX_LINE);let length=0,oversize=false;
process.stdout.on('error',()=>{process.exitCode=1;process.stdin.destroy();});
try {
  for await(const chunk of process.stdin) {
    let start=0;
    for(;;) {
      const end=chunk.indexOf(10,start),until=end===-1?chunk.length:end,part=chunk.subarray(start,until);
      if(!oversize) {
        if(length+part.length>MAX_LINE){oversize=true;length=0;}
        else {part.copy(line,length);length+=part.length;}
      }
      if(end===-1)break;
      await respond(oversize?null:line.subarray(0,length));
      length=0;oversize=false;start=end+1;
    }
  }
  if(length||oversize)await respond(oversize?null:line.subarray(0,length));
} catch {process.exitCode=1;}
finally {state?.db.close();}
