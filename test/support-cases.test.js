import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { NOW, fleetDatabase, fleetEnv } from './support.js';
import { FleetRepository } from '../fleet/repository.js';
import { openCase, consentCase, assignCase, closeCase, readCase, caseGuard } from '../fleet/support/cases.js';
import { actorRef, SUPPORT_CONSENT } from '../fleet/support/contracts.js';

const ISSUER='https://synthetic.cloudflareaccess.com',MINUTE=60000,DAY=86400000;
const denied=error=>error.status===403&&error.code==='SCOPE_DENIED';
async function setup(t) {
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  if(!db.sqlite.prepare("SELECT 1 FROM sqlite_master WHERE name='support_cases'").get())db.sqlite.exec(readFileSync(new URL('../fleet/migrations/0008_support_cases.sql',import.meta.url),'utf8'));
  const env={...fleetEnv(db),CUSTOMER_ENABLED:'true',SUPPORT_ENABLED:'true',REALM_EPOCH:'synthetic-support-realm'};
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(env.REALM_EPOCH);
  const customers={};
  for(const tenant of ['tenant-a','tenant-b']) {
    const s={tenant,installation:'installation-'+tenant.at(-1),environment:'synthetic'},device=crypto.randomUUID(),otherDevice=crypto.randomUUID();
    db.sqlite.prepare('INSERT INTO tenants VALUES(?)').run(tenant);
    db.sqlite.prepare('INSERT INTO installations VALUES(?,?,?,?)').run(tenant,s.installation,s.environment,'Synthetic');
    db.sqlite.prepare(`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
      VALUES(?,'active','sdc-customer-monitoring-v1','version-process-status-only',?,?,'synthetic-admin','synthetic-window','synthetic-notify','synthetic-incident','synthetic-stop','synthetic-return','synthetic-backup',0,?,?)`).run(tenant,now-1,now+10*DAY,now,now);
    for(const id of [device,otherDevice])db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,?,?,'Synthetic',?,?)").run(tenant,id,s.installation,s.environment,id===device?'active':'pending',now);
    const actors={};
    for(const [subject,role] of [['synthetic-support','support_operator'],['synthetic-admin','tenant_admin'],['synthetic-other','support_operator'],['synthetic-auditor','auditor']]) {
      const actor={issuer:ISSUER,subject,expiresAt:now+10*DAY,csrfExpiresAt:now+10*DAY};actors[subject.split('-').at(-1)]=actor;
      db.sqlite.prepare('INSERT INTO admin_memberships VALUES(?,?,?,?,1)').run(tenant,ISSUER,subject,role);
      for(const permission of role==='auditor'?['support.read']:['support.read','support.operate'])db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at)
        VALUES(?,?,?,?,?,?,'device',?,?,1,?,?,?,?)`).run(tenant,crypto.randomUUID(),ISSUER,subject,s.installation,s.environment,device,permission,env.REALM_EPOCH,now-1,now+10*DAY,now);
    }
    customers[tenant]={s,device,otherDevice,...actors,repo:new FleetRepository(db,()=>now,{tenant})};
  }
  const x={db,env,...customers['tenant-a'],customers,now:()=>now,advance:ms=>{now+=ms;}};
  x.body=()=>({case_id:crypto.randomUUID(),device_id:x.device,product:'hermes-mcs',purpose_code:'HEALTH_CHECK'});
  x.open=(body=x.body(),actor=x.support,options={})=>openCase(body,env,x.s,x.repo,actor,crypto.randomUUID(),now,options);
  x.consent=(caseId,overrides={},actor=x.admin,options={})=>consentCase({consent_id:crypto.randomUUID(),case_id:caseId,case_epoch:1,consent_revision:SUPPORT_CONSENT,diagnostic_ids:['runtime.status.v1'],local_consent_epoch:1,...overrides},env,x.s,x.repo,actor,crypto.randomUUID(),now,options);
  x.assign=async(caseId,target=x.other,overrides={},actor=x.admin)=>assignCase({assignment_id:crypto.randomUUID(),case_id:caseId,case_epoch:1,assignee_ref:await actorRef(target),permissions:['case.read','case.operate'],enabled:true,...overrides},env,x.s,x.repo,actor,crypto.randomUUID(),now);
  x.close=(caseId,overrides={},actor=x.support)=>closeCase({close_id:crypto.randomUUID(),case_id:caseId,case_epoch:1,state:'closed',customer_confirmed:false,...overrides},env,x.s,x.repo,actor,crypto.randomUUID(),now);
  x.read=(caseId,actor=x.support,device=x.device)=>readCase({case_id:caseId,device_id:device},env,x.s,x.repo,actor);
  x.allowed=async(caseId,options={})=>{
    const g=caseGuard(env,x.s,{caseId,deviceId:x.device,actor:x.support,...options});
    return Boolean(await x.db.prepare('SELECT 1 AS allowed WHERE '+g.sql).bind(...g.args).first());
  };
  return x;
}

test('R4a case opening binds one device and opaque actors without collecting a free-form reason',async t=>{
  const x=await setup(t),body=x.body(),r=await x.open(body);assert.equal(r.status,201);assert.equal(r.data.case_epoch,1);assert.equal(r.data.expires_at,NOW+30*MINUTE);
  const read=await x.read(body.case_id);assert.equal(read.data.case.device_id,x.device);assert.equal(read.data.consent,null);assert.equal(read.data.assignees.length,2);
  assert.match(read.data.case.created_by,/^[a-f0-9]{64}$/);assert.equal(JSON.stringify(read).includes('synthetic-support'),false);
  await assert.rejects(x.open({...x.body(),reason:'SYNTHETIC_FREE_TEXT'}));
  await assert.rejects(x.open({...x.body(),product:'other-product'}));
  await assert.rejects(x.open({...x.body(),device_id:x.customers['tenant-b'].device}));
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_cases').get().n,1);
});

test('R4a case request IDs replay immutable receipts and conflicting typed or raw bytes return 409',async t=>{
  const x=await setup(t),body=x.body(),first=await x.open(body);
  x.advance(MINUTE);assert.deepEqual(await x.open(body),first);
  await assert.rejects(x.open({...body,purpose_code:'UPDATE_FAILURE'}),e=>e.status===409);
  const raw=x.body();await x.open(raw,x.support,{requestHash:'a'.repeat(64)});
  await assert.rejects(x.open(raw,x.support,{requestHash:'b'.repeat(64)}),e=>e.status===409);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_cases').get().n,2);
});

test('R4a case controls require enabled initialized current realm and self operator owner only',async t=>{
  const x=await setup(t);delete x.env.SUPPORT_ENABLED;await assert.rejects(x.open(),denied);x.env.SUPPORT_ENABLED='true';
  x.db.sqlite.exec('UPDATE realm_settings SET quarantine=1');await assert.rejects(x.open(),denied);x.db.sqlite.exec('UPDATE realm_settings SET quarantine=0');
  delete x.env.REALM_EPOCH;await assert.rejects(x.open(),denied);x.env.REALM_EPOCH='synthetic-support-realm';
  const self={tenant:'self',installation:'self',environment:'synthetic'},device=crypto.randomUUID(),admin={issuer:ISSUER,subject:'synthetic-owner',expiresAt:NOW+DAY,csrfExpiresAt:NOW+DAY};
  x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,'self','synthetic','Synthetic','active',?)").run(device,NOW);
  const body={case_id:crypto.randomUUID(),device_id:device,product:'hermes-mcs',purpose_code:'HEALTH_CHECK'},repo=new FleetRepository(x.db,()=>x.now());
  assert.equal((await openCase(body,x.env,self,repo,admin,crypto.randomUUID(),NOW)).status,201);
  x.db.sqlite.prepare("INSERT INTO admin_memberships VALUES('self',?,'synthetic-self-admin','tenant_admin',1)").run(ISSUER);
  await assert.rejects(openCase({...body,case_id:crypto.randomUUID()},x.env,self,repo,{...admin,subject:'synthetic-self-admin'},crypto.randomUUID(),NOW),denied);
});

test('R4a only separate customer consent enables selected diagnostics and approver does not need an assignee grant',async t=>{
  const x=await setup(t),r=await x.open(),id=r.data.case_id;
  assert.equal(await x.allowed(id),false);await assert.rejects(x.consent(id,{},x.support),denied);
  await assert.rejects(x.consent(id,{diagnostic_ids:['service.restart']}));
  await x.consent(id);assert.equal(await x.allowed(id,{diagnosticId:'runtime.status.v1'}),true);
  assert.equal(await x.allowed(id,{diagnosticId:'notification.health.v1'}),false);
  assert.equal(await x.allowed(id,{actor:x.admin,permission:'case.approve',diagnosticId:'runtime.status.v1'}),true);
  assert.equal(await x.allowed(id,{actor:x.admin,permission:'case.operate'}),false);
  x.advance(30*MINUTE);assert.equal(await x.allowed(id),false);
});

test('R4a case read denies unknown foreign device environment and unassigned callers uniformly',async t=>{
  const x=await setup(t),id=(await x.open()).data.case_id;
  await assert.rejects(x.read(crypto.randomUUID()),denied);await assert.rejects(x.read(id,x.support,x.otherDevice),denied);await assert.rejects(x.read(id,x.other),denied);
  const b=x.customers['tenant-b'],other=await openCase({case_id:crypto.randomUUID(),device_id:b.device,product:'hermes-mcs',purpose_code:'HEALTH_CHECK'},x.env,b.s,b.repo,b.support,crypto.randomUUID(),x.now());
  await assert.rejects(x.read(other.data.case_id),denied);
  await assert.rejects(readCase({case_id:id,device_id:x.device},x.env,{...x.s,environment:'other'},x.repo,x.support),denied);
  await assert.rejects(x.assign(id,x.other,{},x.other),denied);
  await x.assign(id,x.other);assert.equal((await x.read(id,x.other)).status,200);
  await x.assign(id,x.auditor,{permissions:['case.read']});assert.equal((await x.read(id,x.auditor)).status,200);
  assert.equal(await x.allowed(id,{actor:x.auditor}),false);
});

test('R4a reapproval creates a new epoch without extending old receipts or assignee execution grants',async t=>{
  const x=await setup(t),id=(await x.open()).data.case_id,first=await x.consent(id);
  x.advance(20*MINUTE);const renewed=await x.consent(id,{local_consent_epoch:2});
  assert.equal(renewed.data.case_epoch,2);assert.equal(renewed.data.expires_at,x.now()+30*MINUTE);assert.equal(first.data.expires_at,NOW+30*MINUTE);
  assert.equal(await x.allowed(id,{caseEpoch:1,consentEpoch:1}),false);assert.equal(await x.allowed(id,{caseEpoch:2,consentEpoch:2}),false);
  await x.assign(id,x.support,{case_epoch:2});assert.equal(await x.allowed(id,{caseEpoch:2,consentEpoch:2}),true);
  const old=x.db.sqlite.prepare('SELECT revoked_at,expires_at FROM support_case_consents WHERE tenant_id=? AND case_id=? AND case_epoch=1').get(x.s.tenant,id);
  assert.equal(old.expires_at,NOW+30*MINUTE);assert.equal(old.revoked_at,x.now());
  await assert.rejects(x.consent(id,{case_epoch:2,local_consent_epoch:2}),e=>e.status===409);
});

test('R4a close revokes collection but preserves bounded assigned reading and immutable confirmation',async t=>{
  const x=await setup(t),id=(await x.open()).data.case_id;await x.consent(id);
  await assert.rejects(x.close(id,{},x.other),e=>e.status===409);await assert.rejects(x.close(id,{customer_confirmed:true}),denied);
  const closed=await x.close(id);assert.equal(closed.data.state,'closed');assert.equal(closed.data.customer_confirmed,false);assert.equal(await x.allowed(id),false);
  const view=await x.read(id);assert.equal(view.data.case.state,'closed');assert.equal(view.data.consent.active,false);assert.equal(Object.hasOwn(closed.data,'operation_state'),false);
  x.advance(7*DAY);await assert.rejects(x.read(id),denied);
});

test('R4a revoked consent approver membership or R3 grant removes execution authority immediately',async t=>{
  const x=await setup(t),id=(await x.open()).data.case_id;await x.consent(id);assert.equal(await x.allowed(id),true);
  x.db.sqlite.prepare("UPDATE admin_scope_grants SET revoked_at=? WHERE tenant_id=? AND subject=? AND permission='support.operate'").run(x.now(),x.s.tenant,x.admin.subject);
  assert.equal(await x.allowed(id),false);assert.equal((await x.read(id)).status,200);
});

test('R4a current permission and CSRF are rechecked inside consent and close mutation batches',async t=>{
  const x=await setup(t),id=(await x.open()).data.case_id;
  x.db.beforeBatch=async()=>x.db.sqlite.prepare("UPDATE admin_scope_grants SET revoked_at=? WHERE tenant_id=? AND subject=? AND permission='support.operate'").run(x.now(),x.s.tenant,x.admin.subject);
  await assert.rejects(x.consent(id));assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_case_consents').get().n,0);
  x.db.beforeBatch=async()=>x.db.sqlite.prepare("UPDATE support_case_assignees SET revoked_at=? WHERE tenant_id=? AND case_id=? AND permission='case.operate'").run(x.now(),x.s.tenant,id);
  await assert.rejects(x.close(id));assert.equal(x.db.sqlite.prepare('SELECT state FROM support_cases WHERE tenant_id=? AND case_id=?').get(x.s.tenant,id).state,'open');
  await assert.rejects(x.close(id,{}, {...x.support,csrfExpiresAt:x.now()}));
});

test('R4a same-ID concurrent consent and audit rollback never create extra epochs or a successful receipt',async t=>{
  const x=await setup(t),id=(await x.open()).data.case_id,body={consent_id:crypto.randomUUID(),case_id:id,case_epoch:1,consent_revision:SUPPORT_CONSENT,diagnostic_ids:['runtime.status.v1'],local_consent_epoch:1};
  const call=()=>consentCase(body,x.env,x.s,x.repo,x.admin,crypto.randomUUID(),x.now());
  const [a,b]=await Promise.all([call(),call()]);assert.deepEqual(a,b);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_case_consents').get().n,1);
  x.db.failSQL=/INSERT INTO audit_events/;await assert.rejects(x.close(id));assert.equal(x.db.sqlite.prepare('SELECT state FROM support_cases WHERE tenant_id=? AND case_id=?').get(x.s.tenant,id).state,'open');
  assert.equal(await x.allowed(id),true);
});
