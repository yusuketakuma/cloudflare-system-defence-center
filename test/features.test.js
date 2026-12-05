import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, fleetDatabase, fleetEnv } from './support.js';
import { FleetRepository } from '../fleet/repository.js';
import { adminScopeGuard } from '../fleet/tenancy.js';
import { setNotificationPolicy, NOTIFICATION_CONSENT, notifyLifecycleEvents } from '../fleet/notifications.js';
import { createNotificationAdapter } from '../fleet/notification-adapter.js';
import { auditChainSweep, auditDigestSweep, auditIntegrityView } from '../fleet/audit-integrity.js';
import { integritySweep } from '../fleet/integrity.js';
import { createBeaconWorker, createBeaconForwarder } from '../fleet/diagnostics/beacon.js';
import { digest } from '../src/security.js';

const DAY=86400000,ISSUER='https://synthetic.cloudflareaccess.com';
const sql=(db,text,...args)=>db.sqlite.prepare(text).run(...args);
function setup() {
  const db=fleetDatabase();const env={...fleetEnv(db),CUSTOMER_ENABLED:'true',REALM_EPOCH:'synthetic-realm-1',NOTIFICATIONS_ENABLED:'true'};
  sql(db,'UPDATE realm_settings SET realm_epoch=?,initialized=1,quarantine=0 WHERE realm_id=1',env.REALM_EPOCH);
  const tenant='tenant-a',installation='tenant-a-installation',environment='synthetic',device=crypto.randomUUID();
  sql(db,'INSERT INTO tenants VALUES(?)',tenant);
  sql(db,"INSERT INTO installations VALUES(?,?,?,'Synthetic')",tenant,installation,environment);
  sql(db,`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
    VALUES(?,'active','synthetic-consent','versions-only',?,?,'a','m','synthetic_notification','i','s','r','b',0,?,?)`,tenant,NOW-1,NOW+30*DAY,NOW,NOW);
  sql(db,"INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at,last_contact_at) VALUES(?,?,?,?,'Synthetic device','active',?,?)",tenant,device,installation,environment,NOW,NOW-2*DAY);
  sql(db,"INSERT INTO admin_memberships VALUES(?,?,'synthetic-admin','tenant_admin',1)",tenant,ISSUER);
  sql(db,"INSERT INTO admin_scope_grants VALUES(?,?,?,'synthetic-admin',?,?,'device',?,'notification.send',1,?,?,?,NULL,?)",tenant,crypto.randomUUID(),ISSUER,installation,environment,device,env.REALM_EPOCH,NOW-1,NOW+30*DAY,NOW);
  sql(db,'INSERT OR IGNORE INTO global_request_limits VALUES(1,10000,100000)');
  sql(db,'INSERT OR IGNORE INTO request_limits VALUES(?,10000,10000,100000)',tenant);
  return {db,env,s:{tenant,installation,environment},repo:new FleetRepository(db,()=>NOW,{tenant,globalLimits:true}),device};
}
async function policy(x) {
  const targetId=crypto.randomUUID();
  sql(x.db,'INSERT INTO notification_targets VALUES(?,?,?,?,?,?,?,1)',x.s.tenant,targetId,x.s.installation,x.s.environment,x.device,'synthetic_notification','synthetic_alternate');
  const admin={issuer:ISSUER,subject:'synthetic-admin',expiresAt:NOW+30*DAY,csrfExpiresAt:NOW+900000};
  admin.guard=adminScopeGuard(x.env,x.s,admin,{permission:'notification.send',device:x.device});
  const r=await setNotificationPolicy({device_id:x.device,target_id:targetId,enabled:true,consent_revision:NOTIFICATION_CONSENT},x.env,x.s,x.repo,admin,crypto.randomUUID(),NOW);
  assert.equal(r.status,200);
}

test('notification adapter: HMAC署名POST・receipt・unrouted/inspect応答',async()=>{
  const request={notice_id:crypto.randomUUID(),payload_hash:'a'.repeat(64),tenant:'tenant-a',device_id:crypto.randomUUID(),installation:'i',environment:'e',target_id:'t1',notice:{schema_version:'sdc.notification.v1'}};
  const secret='s'.repeat(40);
  const calls=[];
  const fetcher=async(url,init)=>{calls.push({url:String(url),init});
    if(init.method==='POST')return new Response('ok',{status:200,headers:{'x-sdc-receipt':'r1'}});
    return Response.json({delivered:true,receipt_id:'r1'});};
  const adapter=createNotificationAdapter({fetcher,channels:{'tenant-a/t1':{url:'https://notify.invalid/hook',secret}}});
  const accepted=await adapter.dispatch(request);
  assert.equal(accepted.status,'accepted');assert.equal(accepted.receipt_id,'r1');assert.equal(accepted.tenant,'tenant-a');
  assert.match(calls[0].init.headers['x-sdc-signature'],/^v1=[0-9a-f]{64}$/);
  assert.equal(JSON.parse(calls[0].init.body).schema_version,'sdc.notification.v1');
  const inspected=await adapter.inspect(request);assert.equal(inspected.status,'accepted');
  const missing=createNotificationAdapter({channels:{}});
  const rejected=await missing.dispatch(request);
  assert.equal(rejected.status,'rejected');assert.equal(rejected.no_delivery,true);
  // 応答はbindingsのみ(outbox側のexactFields制約に合わせる)。
  for(const key of Object.keys(accepted))assert.ok(['notice_id','payload_hash','tenant','device_id','installation','environment','target_id','status','receipt_id'].includes(key));
});

test('notifyLifecycleEvents: offline端末をDEVICE_OFFLINEとしてqueue・同日dedupe',async()=>{
  const x=setup();await policy(x);
  const r=await notifyLifecycleEvents(x.env,x.s,x.repo,NOW);
  assert.equal(r.queued,1);
  const row=x.db.sqlite.prepare("SELECT payload FROM notification_outbox WHERE tenant_id='tenant-a'").get();
  const n=JSON.parse(row.payload);
  assert.equal(n.code,'DEVICE_OFFLINE');assert.equal(n.device_id,x.device);assert.equal(n.schema_version,'sdc.notification.v1');
  assert.equal((await notifyLifecycleEvents(x.env,x.s,x.repo,NOW)).queued,0,'同一dedupe bucketでは再queueしない');
});

test('notifyLifecycleEvents: telemetry固定カウンタの異常と欠損をqueue・同日dedupe',async()=>{
  const x=setup();await policy(x);
  sql(x.db,'UPDATE devices SET last_contact_at=? WHERE tenant_id=? AND device_id=?',NOW,x.s.tenant,x.device);
  const at=NOW-27*3600000;
  const reportId=crypto.randomUUID();
  sql(x.db,`INSERT INTO device_telemetry_metrics(tenant_id,device_id,report_id,sequence,bucket_start,observed_at,received_at,errors_total,disk_free_mb,semantic_pending,semantic_oldest_age_seconds)
    VALUES(?,?,?,?,?,?,?,?,?,?,?)`,x.s.tenant,x.device,reportId,1,Math.floor(at/3600000)*3600000,at,at,4,5000,1,21600);
  sql(x.db,'INSERT INTO device_telemetry_activity VALUES(?,?,?,?,?)',x.s.tenant,x.device,at,at,reportId);
  const r=await notifyLifecycleEvents(x.env,x.s,x.repo,NOW);
  assert.equal(r.queued,4);
  const codes=x.db.sqlite.prepare("SELECT json_extract(payload,'$.code') code FROM notification_outbox WHERE tenant_id='tenant-a' ORDER BY code").all().map(r=>r.code);
  assert.deepEqual(codes,['TELEMETRY_DISK_LOW','TELEMETRY_ERRORS','TELEMETRY_JOBS_STALLED','TELEMETRY_MISSING']);
  assert.equal((await notifyLifecycleEvents(x.env,x.s,x.repo,NOW)).queued,0,'同一dedupe bucketでは再queueしない');
});

test('auditChainSweep: entry_hash連鎖・head固定・view',async()=>{
  const x=setup();
  sql(x.db,"INSERT INTO audit_events(tenant_id,audit_id,actor_kind,actor_id,action,resource_id,epoch,result,created_at) VALUES(?,?,'system','a','A1','r',NULL,'ok',?)",x.s.tenant,crypto.randomUUID(),NOW);
  sql(x.db,"INSERT INTO audit_events(tenant_id,audit_id,actor_kind,actor_id,action,resource_id,epoch,result,created_at) VALUES(?,?,'system','a','A2','r',NULL,'ok',?)",x.s.tenant,crypto.randomUUID(),NOW+1);
  const r1=await auditChainSweep(x.repo,x.s.tenant,NOW);
  assert.equal(r1.linked,2);assert.ok(r1.head&&r1.head.length===64);
  const h1=x.db.sqlite.prepare('SELECT entry_hash FROM audit_events WHERE tenant_id=? ORDER BY rowid LIMIT 1').get(x.s.tenant).entry_hash;
  const h2=x.db.sqlite.prepare('SELECT entry_hash FROM audit_events WHERE tenant_id=? ORDER BY rowid DESC LIMIT 1').get(x.s.tenant).entry_hash;
  assert.equal(h2,r1.head);
  sql(x.db,"INSERT INTO audit_events(tenant_id,audit_id,actor_kind,actor_id,action,resource_id,epoch,result,created_at) VALUES(?,?,'system','a','A3','r',NULL,'ok',?)",x.s.tenant,crypto.randomUUID(),NOW+2);
  const r2=await auditChainSweep(x.repo,x.s.tenant,NOW);
  assert.equal(r2.linked,1);assert.notEqual(r2.head,h2,'新行でheadが進む');
  const view=await auditIntegrityView(x.repo,x.s.tenant);
  assert.equal(view.chain.head_hash,r2.head);assert.equal(view.pending_unlinked,0);
});

test('auditIntegrityView: digest採用は時刻同位でも最大seqを返す',async()=>{
  const x=setup();
  sql(x.db,'INSERT INTO audit_digests(tenant_id,digest_id,seq,head_hash,payload,signature,created_at) VALUES(?,?,?,?,?,?,?)',
    x.s.tenant,'digest-old',1,'1'.repeat(64),'{}',null,NOW);
  sql(x.db,'INSERT INTO audit_digests(tenant_id,digest_id,seq,head_hash,payload,signature,created_at) VALUES(?,?,?,?,?,?,?)',
    x.s.tenant,'digest-new',2,'2'.repeat(64),'{}',null,NOW);
  const view=await auditIntegrityView(x.repo,x.s.tenant);
  assert.equal(view.latest_digest.digest_id,'digest-new');
  assert.equal(view.latest_digest.seq,2);
});

test('integritySweep: assets hash照合・不一致検出・未適用DBはskip',async()=>{
  const x=setup();
  let r=await integritySweep(x.repo,x.s.tenant,NOW);assert.equal(r.skipped,true);
  x.db.sqlite.exec('CREATE TABLE mcs_auto_publication_assets(publication_id TEXT,asset_name TEXT,object_sha256 TEXT,size INTEGER,bytes BLOB,PRIMARY KEY(publication_id,asset_name))');
  const good='hello-integrity';const goodHash=await digest(good);
  sql(x.db,'INSERT INTO mcs_auto_publication_assets VALUES(?,?,?,?,?)','p1','release-core.json',goodHash,good.length,good);
  sql(x.db,'INSERT INTO mcs_auto_publication_assets VALUES(?,?,?,?,?)','p1','compatibility.json','0'.repeat(64),4,'bad!');
  r=await integritySweep(x.repo,x.s.tenant,NOW);
  assert.equal(r.checked,2);assert.equal(r.mismatch,1);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) c FROM audit_events WHERE action='INTEGRITY_MISMATCH'").get().c,1);
});

test('beacon worker: HMAC署名で固定recordを冪等格納・不正署名401',async()=>{
  const key='k'.repeat(40),records=[];
  const x=setup();
  const env={...x.env,BEACON_HOST:'beacon.invalid',BEACON_KEY:key};
  const worker=createBeaconWorker(()=>NOW);
  const record={schema_version:'sdc.diagnostics.platform-fault.v1',component:'ingest',code:'UNEXPECTED',bucket_start:Math.floor(NOW/600000)*600000};
  const body=JSON.stringify(record);
  const k=await crypto.subtle.importKey('raw',new TextEncoder().encode(key),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const sig=[...new Uint8Array(await crypto.subtle.sign('HMAC',k,new TextEncoder().encode(body)))].map(b=>b.toString(16).padStart(2,'0')).join('');
  const post=signature=>new Request('https://beacon.invalid/v1/platform-beacon',{method:'POST',headers:{'content-type':'application/json','x-sdc-signature':signature},body});
  const res=await worker.fetch(post('v1='+sig),env);
  assert.equal(res.status,200);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM platform_beacon').get().c,1);
  const again=await worker.fetch(post('v1='+sig),env);
  assert.equal(again.status,200,'冪等再送もaccepted');
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) c FROM platform_beacon').get().c,1);
  const bad=await worker.fetch(post('v1='+'0'.repeat(64)),env);
  assert.equal(bad.status,401);
  // forwarder→worker の結線: createPlatformLogObserver相当のrecordを受けて格納される。
  const sent=[];const forward=createBeaconForwarder({url:'https://beacon.invalid/v1/platform-beacon',key,fetcher:async(url,init)=>{sent.push(init);return worker.fetch(new Request(url,init),env);}});
  assert.ok(forward);
  assert.equal(await forward(record),true);
});
