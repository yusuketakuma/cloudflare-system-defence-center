import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, fleetDatabase, fleetEnv } from './support.js';
import { FleetRepository } from '../fleet/repository.js';
import { NOTIFICATION_CONSENT, setNotificationPolicy, runNotifications } from '../fleet/notifications.js';
import { digest } from '../src/security.js';

const HOUR=3600000;
const finding=overrides=>({resolution:'open',version_match:'affected',exposure:'unknown',intel_health:'fresh',kev_health:'fresh',known_exploited:false,kind:'vulnerability',...overrides});
const keys=['notice_id','payload_hash','tenant','device_id','installation','environment','target_id'];
const bound=request=>Object.fromEntries(keys.map(k=>[k,request[k]]));
function notifier() {
  const calls={dispatch:[],inspect:[]},receipts=new Map();
  return {calls,receipts,capabilities:{tenantScoped:true,stableReceipts:true,inspectable:true},
    async dispatch(request) {calls.dispatch.push(request);const receipt={...bound(request),status:'accepted',receipt_id:'synthetic-receipt-'+calls.dispatch.length};receipts.set(request.notice_id,receipt);return receipt;},
    async inspect(request) {calls.inspect.push(request);return receipts.get(request.notice_id)??{...bound(request),status:'unknown',receipt_id:'synthetic-unknown'};},
  };
}
async function setup(t) {
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  const env={...fleetEnv(db),CUSTOMER_ENABLED:'true',REALM_EPOCH:'synthetic-realm',NOTIFICATIONS_ENABLED:'true'};
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?,activated_at=?').run(env.REALM_EPOCH,now);
  db.sqlite.exec('INSERT INTO global_request_limits VALUES(1,10000,100000)');
  const customers={};
  for(const tenant of ['tenant-a','tenant-b']) {
    const s={tenant,installation:'installation-'+tenant.at(-1),environment:'synthetic'},device=crypto.randomUUID(),other=crypto.randomUUID();
    const admin={issuer:'https://synthetic.cloudflareaccess.com',subject:'synthetic-admin',expiresAt:now+10*86400000,csrfExpiresAt:now+10*86400000};
    db.sqlite.prepare('INSERT INTO tenants VALUES(?)').run(tenant);
    db.sqlite.prepare('INSERT INTO installations VALUES(?,?,?,?)').run(tenant,s.installation,s.environment,'Synthetic');
    db.sqlite.prepare(`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
      VALUES(?,'active','sdc-customer-monitoring-v1','version-process-status-only',?,?,'synthetic-admin','synthetic-window','synthetic-notify','synthetic-incident','synthetic-stop','synthetic-return','synthetic-backup',0,?,?)`).run(tenant,now-1,now+10*86400000,now,now);
    db.sqlite.prepare("INSERT INTO admin_memberships VALUES(?,?,?,'tenant_admin',1)").run(tenant,admin.issuer,admin.subject);
    // Preserve the R3 one-active-device gate; the other registered device has no grant.
    for(const id of [device,other])db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,?,?,'Synthetic',?,?)").run(tenant,id,s.installation,s.environment,id===device?'active':'pending',now);
    db.sqlite.prepare("INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at) VALUES(?,?,?,?,?,?,'device',?,'notification.send',1,?,?,?,?)")
      .run(tenant,crypto.randomUUID(),admin.issuer,admin.subject,s.installation,s.environment,device,env.REALM_EPOCH,now-1,now+10*86400000,now);
    db.sqlite.prepare('INSERT INTO notification_targets VALUES(?,?,?,?,?,?,?,1)').run(tenant,'synthetic-target',s.installation,s.environment,device,'synthetic-notify','synthetic-alternate');
    const repo=new FleetRepository(db,()=>now,{tenant}),body={device_id:device,target_id:'synthetic-target',enabled:true,consent_revision:NOTIFICATION_CONSENT};
    customers[tenant]={s,device,other,admin,repo,body};
  }
  const x={db,env,...customers['tenant-a'],customers,advance:ms=>{now+=ms;},now:()=>now};
  x.policy=(overrides={},customer=x)=>setNotificationPolicy({...customer.body,...overrides},env,customer.s,customer.repo,customer.admin,crypto.randomUUID(),now);
  x.add=async(value=finding(),id=null,device=x.device,tenant=x.s.tenant)=>{
    id??=await digest('synthetic-finding-'+crypto.randomUUID());
    db.sqlite.prepare('INSERT INTO vulnerability_findings(tenant_id,device_id,finding_id,finding,updated_at) VALUES(?,?,?,?,?)').run(tenant,device,id,typeof value==='string'?value:JSON.stringify(value),now);return id;
  };
  x.run=(n,customer=x)=>runNotifications(env,customer.s,customer.repo,{notifier:n});
  x.outbox=()=>db.sqlite.prepare('SELECT * FROM notification_outbox WHERE tenant_id=? ORDER BY created_at,reminder,notice_id').all(x.s.tenant);
  return x;
}

test('R3 notification approval rejects foreign/same-tenant other device, URL refs, unknown fields and non-admin role',async t=>{
  const x=await setup(t),b=x.customers['tenant-b'];
  for(const body of [{device_id:b.device},{device_id:x.other},{target_id:'https://synthetic.invalid'},{extra:'synthetic'},{consent_revision:'sdc-self-monitoring-v1'}])
    await assert.rejects(x.policy(body));
  x.db.sqlite.prepare("UPDATE admin_memberships SET role='support_operator' WHERE tenant_id=?").run(x.s.tenant);
  await assert.rejects(x.policy());
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM notification_policies').get().n,0);
});

test('R3 notifications require explicit flag and adapter; unavailable delivery keeps agreed alternate metadata and attempts zero',async t=>{
  const x=await setup(t),n=notifier();await x.policy();await x.add();
  delete x.env.NOTIFICATIONS_ENABLED;
  assert.equal((await x.run(n)).code,'notifications_disabled');assert.equal(x.outbox().length,0);
  x.env.NOTIFICATIONS_ENABLED='true';const result=await x.run();
  assert.equal(result.unavailable,1);assert.equal(x.outbox()[0].state,'pending');assert.equal(x.outbox()[0].attempts,0);
  assert.equal(x.outbox()[0].last_code,'DELIVERY_UNAVAILABLE');
  assert.equal(x.db.sqlite.prepare('SELECT alternate_ref FROM notification_policies WHERE tenant_id=?').get(x.s.tenant).alternate_ref,'synthetic-alternate');
  assert.equal(n.calls.dispatch.length,0);
  assert.equal((await runNotifications(x.env,{tenant:'self',installation:'self',environment:'synthetic'},new FleetRepository(x.db),{notifier:n})).code,'notifications_disabled');
});

test('R3 accepted notification is destination acceptance with a fixed projection and no source text',async t=>{
  const x=await setup(t),n=notifier();await x.policy();await x.add(finding({source:'synthetic-private-source',description:'SYNTHETIC_RAW_NOT_ALLOWED',url:'https://synthetic.invalid'}));
  const result=await x.run(n);assert.equal(result.accepted,1);assert.equal(result.code,'notifications_complete');
  assert.equal(x.outbox()[0].state,'accepted');assert.equal(x.outbox()[0].last_code,'DELIVERY_ACCEPTED');
  assert.equal(n.calls.dispatch.length,1);assert.equal(n.calls.dispatch[0].tenant,'tenant-a');
  const raw=JSON.stringify(n.calls.dispatch[0]);assert.equal(raw.includes('SYNTHETIC_RAW_NOT_ALLOWED'),false);assert.equal(raw.includes('synthetic-private-source'),false);assert.equal(raw.includes('https:'),false);
  assert.equal(Object.hasOwn(n.calls.dispatch[0].notice,'delivered'),false);assert.equal(Object.hasOwn(n.calls.dispatch[0].notice,'read'),false);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM notification_outbox WHERE tenant_id='tenant-b'").get().n,0);
});

test('R3 notification enqueue reports a DB second-boundary conflict as partial and retries on the next scan',async t=>{
  const x=await setup(t),n=notifier();await x.policy();await x.add();
  x.db.beforeBatch=()=>x.advance(1000);
  const conflict=await x.run(n);assert.equal(conflict.code,'notifications_partial');assert.equal(conflict.conflicts,1);
  assert.equal(x.outbox().length,0);assert.equal(n.calls.dispatch.length,0);
  const retry=await x.run(n);assert.equal(retry.code,'notifications_complete');assert.equal(retry.accepted,1);
  assert.equal(x.outbox().length,1);assert.equal(n.calls.dispatch.length,1);
});

test('R3 same normalized finding generation deduplicates churn and reminders are at least six hours with a three-notice cap',async t=>{
  const x=await setup(t),n=notifier();await x.policy();const id=await x.add();
  await x.run(n);
  x.db.sqlite.prepare('UPDATE vulnerability_findings SET finding=?,updated_at=updated_at+1 WHERE tenant_id=? AND finding_id=?').run(JSON.stringify(finding({source_revision:'synthetic-new-revision'})),x.s.tenant,id);
  x.advance(6*HOUR-1);await x.run(n);assert.equal(n.calls.dispatch.length,1);
  x.advance(1);await x.run(n);assert.equal(n.calls.dispatch.length,2);
  x.advance(6*HOUR);await x.run(n);assert.equal(n.calls.dispatch.length,3);
  x.advance(12*HOUR);await x.run(n);assert.equal(n.calls.dispatch.length,3);
  assert.deepEqual(x.outbox().map(row=>row.reminder),[1,2,3]);
});

test('R3 ACK loss is inspected by the immutable receipt without redispatch, even after consent is revoked',async t=>{
  const x=await setup(t),n=notifier();await x.policy();await x.add();
  const dispatch=n.dispatch;n.dispatch=async request=>{await dispatch(request);throw new Error('SYNTHETIC_ACK_LOSS');};
  assert.equal((await x.run(n)).unknown,1);assert.equal(x.outbox()[0].state,'unknown');
  x.db.sqlite.prepare("UPDATE tenant_contracts SET state='stopping',policy_epoch=policy_epoch+1 WHERE tenant_id=?").run(x.s.tenant);
  x.env.NOTIFICATIONS_ENABLED='false';x.advance(300000);
  assert.equal((await x.run(n)).accepted,1);assert.equal(n.calls.dispatch.length,1);assert.equal(n.calls.inspect.length,1);assert.equal(x.outbox()[0].state,'accepted');
});

test('R3 grant expiry immediately after dispatch intent prevents the external boundary',async t=>{
  const x=await setup(t),n=notifier();await x.policy();await x.add();
  const hook=async statements=>{
    if(statements.some(statement=>/UPDATE notification_outbox SET state='dispatching'/.test(statement.sql)))x.db.sqlite.prepare('UPDATE admin_scope_grants SET revoked_at=? WHERE tenant_id=?').run(x.now(),x.s.tenant);
    else x.db.afterCommit=hook;
  };x.db.afterCommit=hook;
  const result=await x.run(n);assert.equal(result.canceled,1);assert.equal(n.calls.dispatch.length,0);assert.equal(x.outbox()[0].state,'canceled');
});

test('R3 quarantine and old realm leave unknown receipts untouched and do not contact an adapter',async t=>{
  const x=await setup(t),n=notifier();await x.policy();await x.add();
  n.dispatch=async request=>{n.calls.dispatch.push(request);throw new Error('SYNTHETIC_UNCERTAINTY');};
  await x.run(n);const before=x.outbox()[0];x.advance(300000);
  x.db.sqlite.exec('UPDATE realm_settings SET quarantine=1');await x.run(n);
  assert.equal(n.calls.inspect.length,0);assert.deepEqual(x.outbox()[0],before);
  x.db.sqlite.exec('UPDATE realm_settings SET quarantine=0');x.env.REALM_EPOCH='synthetic-restored-realm';await x.run(n);
  assert.equal(n.calls.inspect.length,0);assert.deepEqual(x.outbox()[0],before);
});

test('R3 only definitive no-delivery rejection retries, with bounded backoff and three attempts',async t=>{
  const x=await setup(t),n=notifier();await x.policy();await x.add();
  n.dispatch=async request=>{n.calls.dispatch.push(request);return {...bound(request),status:'rejected',receipt_id:'synthetic-rejected',no_delivery:true,retryable:true};};
  await x.run(n);assert.equal(x.outbox()[0].retryable,1);assert.equal(x.outbox()[0].attempts,1);
  x.advance(299999);await x.run(n);assert.equal(n.calls.dispatch.length,1);
  x.advance(1);await x.run(n);assert.equal(n.calls.dispatch.length,2);
  x.advance(1800000);await x.run(n);assert.equal(n.calls.dispatch.length,3);assert.equal(x.outbox()[0].retryable,0);
  await x.run(n);assert.equal(n.calls.dispatch.length,3);assert.equal(x.outbox()[0].last_code,'DELIVERY_FAILED');
});

test('R3 mismatched or expanded adapter receipts remain unknown and cannot create another reminder',async t=>{
  const x=await setup(t),n=notifier();await x.policy();const id=await x.add();
  n.dispatch=async request=>{n.calls.dispatch.push(request);return {...bound(request),tenant:'tenant-b',status:'accepted',receipt_id:'synthetic-wrong'};};
  await x.run(n);assert.equal(x.outbox()[0].state,'unknown');
  x.db.sqlite.prepare('UPDATE vulnerability_findings SET finding=? WHERE tenant_id=? AND finding_id=?').run(JSON.stringify(finding({resolution:'mitigated'})),x.s.tenant,id);
  x.advance(6*HOUR);await x.run(n);assert.equal(x.outbox().length,1);assert.equal(n.calls.dispatch.length,1);assert.equal(n.calls.inspect.length,1);
});

test('R3 disabling policy cancels pending work while retaining unknown receipt inspection',async t=>{
  const x=await setup(t),n=notifier();await x.policy();await x.add();
  await x.run();assert.equal(x.outbox()[0].state,'pending');await x.policy({enabled:false});assert.equal(x.outbox()[0].state,'canceled');
  x.advance(6*HOUR);await x.policy();await x.add();n.dispatch=async request=>{n.calls.dispatch.push(request);throw new Error('SYNTHETIC_UNCERTAINTY');};
  await x.run(n);const count=n.calls.dispatch.length;assert.equal(count>0,true);
  await x.policy({enabled:false});x.advance(300000);await x.run(n);
  assert.equal(n.calls.dispatch.length,count);assert.equal(n.calls.inspect.length>0,true);
});

test('R3 missing global quota or invalid findings do not dispatch and never persist raw exceptions',async t=>{
  const x=await setup(t),n=notifier();await x.policy();await x.add();await x.add('{"resolution":"SYNTHETIC_BAD_STATE"}');
  x.db.sqlite.exec('DELETE FROM global_request_limits');
  const result=await x.run(n);assert.equal(result.unavailable,2);assert.equal(n.calls.dispatch.length,0);assert.equal(x.outbox()[0].attempts,0);assert.equal(x.outbox()[0].last_code,'DELIVERY_QUOTA_BLOCKED');
  assert.equal(JSON.stringify(x.outbox()).includes('SYNTHETIC_BAD_STATE'),false);
});

test('R3 per-policy keyset scan advances past fifty findings and old unknowns do not starve pending notices',async t=>{
  const x=await setup(t);await x.policy();
  for(let i=0;i<60;i++)await x.add(finding(),i.toString(16).padStart(64,'0'));
  assert.equal((await x.run()).scanned,50);assert.equal(x.outbox().length,50);
  assert.equal((await x.run()).scanned,10);assert.equal(x.outbox().length,60);
  assert.equal(x.db.sqlite.prepare('SELECT scan_cursor FROM notification_policies WHERE tenant_id=?').get(x.s.tenant).scan_cursor,'');
  const n=notifier();x.advance(300000);await x.run(n);assert.equal(n.calls.dispatch.length,25);
  x.db.sqlite.prepare("UPDATE notification_outbox SET state='unknown',next_due=0 WHERE tenant_id=? AND state='accepted'").run(x.s.tenant);
  await x.run(n);assert.equal(n.calls.inspect.length,25);assert.equal(n.calls.dispatch.length,50);
});
