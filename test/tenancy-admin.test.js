import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, fleetDatabase, fleetEnv, accessFixture } from './support.js';
import { createConsole } from '../fleet/console.js';
import { csrfToken } from '../fleet/access.js';
import { FleetRepository } from '../fleet/repository.js';
import { requestTenantStop } from '../fleet/retention.js';

const ISSUER='https://synthetic.cloudflareaccess.com';
const OWNER='synthetic-owner';

async function setup(t) {
  const db=fleetDatabase();t.after(()=>db.close());
  const env={...fleetEnv(db),REALM_EPOCH:'synthetic-realm-1',CUSTOMER_ENABLED:'true'};
  db.sqlite.exec("UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch='synthetic-realm-1' WHERE realm_id=1");
  const jwt=await accessFixture(env),worker=createConsole(()=>NOW,jwt.fetcher);
  const req=async(path,{method='GET',subject=OWNER,body,headers={}}={})=>new Request('https://console.invalid'+path,{method,headers:{'cf-access-jwt-assertion':await jwt.token({sub:subject}),origin:'https://console.invalid','content-type':'application/json',...headers},...(body===undefined?{}:{body:JSON.stringify(body)})});
  const post=async(suffix,body,{subject=OWNER}={})=>worker.fetch(await req('/admin/v1/tenancy/'+suffix,{method:'POST',subject,body:{...body,csrf:await csrfToken(env,{issuer:ISSUER,subject},NOW)}}),env);
  const get=async(path='/tenancy',subject=OWNER)=>worker.fetch(await req(path,{subject}),env);
  const onboardBody=(over={})=>({request_id:crypto.randomUUID(),tenant_id:'tenant-x',installation_id:'inst-x',environment:'synthetic',display_name:'Synthetic tenant',admin_issuer:ISSUER,admin_subject:'tenant-x-admin',permissions:['fleet.read','audit.read','lifecycle.manage'],ttl_days:30,...over});
  return {db,env,jwt,worker,req,post,get,onboardBody};
}
const one=(db,sql,...args)=>db.sqlite.prepare(sql).get(...args);
const all=(db,sql,...args)=>db.sqlite.prepare(sql).all(...args);

test('tenancy admin onboard creates the tenant bundle and replays idempotently',async t=>{
  const x=await setup(t),body=x.onboardBody();
  const r=await x.post('tenants',body);assert.equal(r.status,201);const data=await r.json();
  assert.equal(data.code,'tenant_onboarded');assert.equal(data.tenant_id,'tenant-x');assert.equal(data.installation_id,'inst-x');assert.equal(data.grant_ids.length,3);
  assert.equal(one(x.db,'SELECT state FROM tenant_contracts WHERE tenant_id=?','tenant-x').state,'draft');
  const member=one(x.db,'SELECT role,active FROM admin_memberships WHERE tenant_id=? AND subject=?','tenant-x','tenant-x-admin');
  assert.equal(member.role,'tenant_admin');assert.equal(member.active,1);
  const grants=all(x.db,'SELECT * FROM admin_scope_grants WHERE tenant_id=? ORDER BY permission','tenant-x');
  assert.equal(grants.length,3);
  for(const g of grants){assert.equal(g.realm_epoch,x.env.REALM_EPOCH);assert.equal(g.policy_epoch,1);assert.equal(g.scope_kind,'installation');assert.equal(g.device_id,null);assert.equal(g.revoked_at,null);assert.ok(g.expires_at>g.not_before);assert.equal(g.environment,'synthetic');}
  assert.deepEqual(grants.map(g=>g.permission),['audit.read','fleet.read','lifecycle.manage']);
  assert.ok(one(x.db,"SELECT COUNT(*) n FROM audit_events WHERE tenant_id='self' AND action='TENANCY_TENANT_ONBOARDED' AND resource_id='tenant-x'").n>=1);
  const strip=({request_id,...rest})=>rest;
  const again=await x.post('tenants',body);assert.equal(again.status,200);assert.deepEqual(strip(await again.json()),strip(data));
  assert.equal(one(x.db,'SELECT COUNT(*) n FROM tenants WHERE tenant_id=?','tenant-x').n,1);
  assert.equal(one(x.db,'SELECT COUNT(*) n FROM admin_scope_grants WHERE tenant_id=?','tenant-x').n,3);
  assert.equal((await x.post('tenants',{...body,display_name:'Changed name'})).status,409);
});

test('tenancy admin natural key conflicts return 409 without partial writes',async t=>{
  const x=await setup(t);assert.equal((await x.post('tenants',x.onboardBody())).status,201);
  const memberships=one(x.db,'SELECT COUNT(*) n FROM admin_memberships').n;
  assert.equal((await x.post('tenants',x.onboardBody())).status,409);
  assert.equal(one(x.db,'SELECT COUNT(*) n FROM installations WHERE tenant_id=?','tenant-x').n,1);
  assert.equal(one(x.db,'SELECT COUNT(*) n FROM admin_memberships').n,memberships);
  assert.equal(one(x.db,'SELECT COUNT(*) n FROM tenant_contracts WHERE tenant_id=?','tenant-x').n,1);
});

test('tenancy admin rejects callers without self operator_owner on POST and GET',async t=>{
  const x=await setup(t);
  x.db.sqlite.exec(`INSERT INTO tenants VALUES('tenant-y');INSERT INTO admin_memberships VALUES('tenant-y','${ISSUER}','customer-admin','tenant_admin',1)`);
  for(const subject of ['synthetic-stranger','customer-admin']) {
    assert.equal((await x.post('tenants',x.onboardBody(),{subject})).status,403,subject);
    assert.equal((await x.get('/tenancy',subject)).status,403,subject);
    assert.equal((await x.get('/tenancy/tenant-y',subject)).status,403,subject);
  }
  assert.equal(one(x.db,'SELECT COUNT(*) n FROM tenants WHERE tenant_id=?','tenant-x').n??0,0);
});

test('tenancy admin manages membership roles and never revives grants of a revoked or re-roled member',async t=>{
  const x=await setup(t);assert.equal((await x.post('tenants',x.onboardBody())).status,201);
  const member=(subject,action,role)=>x.post('members',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',issuer:ISSUER,subject,action,...(role?{role}:{})});
  const role=subject=>one(x.db,'SELECT role,active FROM admin_memberships WHERE tenant_id=? AND subject=?','tenant-x',subject);
  const live=subject=>one(x.db,'SELECT COUNT(*) n FROM admin_scope_grants WHERE tenant_id=? AND subject=? AND revoked_at IS NULL','tenant-x',subject).n;
  const grant=subject=>x.post('grants',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',issuer:ISSUER,subject,installation_id:'inst-x',permission:'audit.read',ttl_days:5});
  assert.equal((await member('op-1','grant','support_operator')).status,200);assert.equal((await grant('op-1')).status,200);
  assert.equal((await member('op-1','grant','support_operator')).status,200);assert.equal(live('op-1'),1,'same role keeps grants');
  assert.equal((await member('op-1','grant','auditor')).status,200);assert.equal(role('op-1').role,'auditor');assert.equal(live('op-1'),0,'role change revokes grants');
  assert.equal((await grant('op-1')).status,200);
  assert.equal((await member('op-1','revoke')).status,200);assert.equal(role('op-1').active,0);
  assert.equal((await member('op-1','grant','auditor')).status,200);assert.equal(live('op-1'),0,'re-adding does not revive grants');
  assert.equal(live('tenant-x-admin'),3,'other members are untouched');
  assert.equal((await member('op-2','grant','operator_owner')).status,400);assert.equal((await member('ghost','revoke')).status,409);
});

test('tenancy admin rejects the operator tenant on every route',async t=>{
  const x=await setup(t),r=()=>({request_id:crypto.randomUUID(),tenant_id:'self'});
  for(const [route,body]of [['tenants',x.onboardBody({tenant_id:'self'})],['members',{...r(),issuer:ISSUER,subject:'op-2',action:'grant',role:'auditor'}],['grants',{...r(),issuer:ISSUER,subject:'op-2',installation_id:'self',permission:'fleet.read',ttl_days:5}],['grants/revoke',{...r(),grant_id:crypto.randomUUID()}],['contracts/lifecycle',{...r(),target:'revoked'}]])
    assert.equal((await x.post(route,body)).status,403,route);
  assert.equal((await x.post('installations',{...r(),tenant_id:'tenant-x'})).status,400,'a second installation would block the tenant stop and retention');
});

test('tenancy admin rejects a wrong CSRF token, global permissions, other environments and customer-scope paths',async t=>{
  const x=await setup(t),count=()=>one(x.db,"SELECT COUNT(*) n FROM tenants WHERE tenant_id!='self'").n,before=count();
  const forged=await x.worker.fetch(await x.req('/admin/v1/tenancy/tenants',{method:'POST',body:{...x.onboardBody(),csrf:'1.'+'a'.repeat(64)}}),x.env);
  assert.equal(forged.status,403);
  for(const permission of ['release.rollout.manage','fleet.health.read'])assert.equal((await x.post('tenants',x.onboardBody({permissions:['fleet.read','lifecycle.manage',permission]}))).status,400,permission);
  assert.equal((await x.post('tenants',x.onboardBody({environment:'production'}))).status,400);
  assert.equal((await x.post('tenants',x.onboardBody({admin_issuer:'https://other.invalid'}))).status,400);
  for(const only of ['fleet.read','lifecycle.manage'])assert.equal((await x.post('tenants',x.onboardBody({permissions:[only]}))).status,400,'a tenant that cannot be stopped is refused');
  assert.equal(count(),before);
  assert.equal((await x.post('tenants',x.onboardBody())).status,201);
  for(const permission of ['release.rollout.manage','fleet.health.read'])assert.equal((await x.post('grants',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',issuer:ISSUER,subject:'tenant-x-admin',installation_id:'inst-x',permission,ttl_days:5})).status,400,permission);
  const scoped=await x.worker.fetch(await x.req('/tenants/tenant-x/inst-x/admin/v1/tenancy/members',{method:'POST',subject:'tenant-x-admin',body:{request_id:crypto.randomUUID(),tenant_id:'tenant-x',issuer:ISSUER,subject:'op',action:'grant',role:'auditor'}}),x.env);
  assert.ok(scoped.status>=400);assert.equal(one(x.db,"SELECT COUNT(*) n FROM admin_memberships WHERE subject='op'").n,0);
});

test('tenancy admin issues and revokes grants bound to current epochs, only while the contract is open',async t=>{
  const x=await setup(t);assert.equal((await x.post('tenants',x.onboardBody())).status,201);
  x.db.sqlite.exec("UPDATE tenant_contracts SET policy_epoch=7 WHERE tenant_id='tenant-x'");
  const grant=(extra={})=>x.post('grants',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',issuer:ISSUER,subject:'tenant-x-admin',installation_id:'inst-x',permission:'fleet.read',ttl_days:10,...extra});
  const issue=await grant();assert.equal(issue.status,200);const issued=await issue.json();assert.equal(issued.code,'grant_issued');
  const row=()=>one(x.db,'SELECT * FROM admin_scope_grants WHERE grant_id=?',issued.grant_id),g=row();
  assert.equal(g.policy_epoch,7);assert.equal(g.realm_epoch,x.env.REALM_EPOCH);assert.equal(g.scope_kind,'installation');assert.equal(g.device_id,null);assert.equal(g.environment,'synthetic');
  assert.equal((await grant({subject:'nobody'})).status,409);assert.equal((await grant({device_id:crypto.randomUUID()})).status,400);
  const revoke=grant_id=>x.post('grants/revoke',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',grant_id});
  assert.equal((await revoke(issued.grant_id)).status,200);assert.ok(row().revoked_at);
  assert.equal((await revoke(issued.grant_id)).status,200);assert.equal((await revoke(crypto.randomUUID())).status,409);
  x.db.sqlite.exec('PRAGMA ignore_check_constraints=ON');
  for(const state of ['stopping','retention','revoked','deleted']) {
    x.db.sqlite.prepare("UPDATE tenant_contracts SET state=? WHERE tenant_id='tenant-x'").run(state);
    assert.equal((await grant()).status,409,state);
    assert.equal((await x.post('members',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',issuer:ISSUER,subject:'late',action:'grant',role:'auditor'})).status,409,state);
  }
});

const CONSENT={consent_revision:'rev-1',consent_scope:'versions-only',administrator_ref:'admin-1',maintenance_ref:'mnt-1',notification_ref:'ntf-1',incident_ref:'inc-1',stop_ref:'stp-1',return_delete_ref:'ret-1',backup_ref:'bak-1',consented_at:NOW-1000,consent_expires_at:NOW+86400000,monthly_cost_limit_minor:1000,currency:'JPY'};
const lifecycle=(x,target,extra={},tenant_id='tenant-x')=>x.post('contracts/lifecycle',{request_id:crypto.randomUUID(),tenant_id,target,...extra});
const contractOf=x=>one(x.db,'SELECT * FROM tenant_contracts WHERE tenant_id=?','tenant-x');

test('tenancy admin activates or discards a draft contract and nothing else',async t=>{
  const x=await setup(t);assert.equal((await x.post('tenants',x.onboardBody())).status,201);
  assert.equal((await lifecycle(x,'active')).status,400);assert.equal((await lifecycle(x,'active',{...CONSENT,return_delete_ref:'返却 手順'})).status,400);
  assert.equal((await lifecycle(x,'active',{...CONSENT,consent_expires_at:NOW-1})).status,400);
  assert.equal((await lifecycle(x,'active',CONSENT)).status,200);
  const active=contractOf(x);assert.equal(active.state,'active');assert.equal(active.consent_revision,'rev-1');assert.equal(active.currency,'JPY');
  assert.equal((await lifecycle(x,'stopping')).status,400);assert.equal((await lifecycle(x,'revoked')).status,409);assert.equal((await lifecycle(x,'active',CONSENT)).status,409);
  assert.deepEqual(contractOf(x),active,'an active contract is changed only by the formal stop');
  assert.equal((await lifecycle(x,'revoked',{},'ghost')).status,404);
});

test('tenancy admin discarding a draft revokes its grants for good',async t=>{
  const x=await setup(t);assert.equal((await x.post('tenants',x.onboardBody())).status,201);
  assert.equal((await lifecycle(x,'revoked',{consent_revision:'rev-1'})).status,400);assert.equal((await lifecycle(x,'revoked')).status,200);
  assert.equal(contractOf(x).state,'revoked');assert.ok(contractOf(x).revoked_at);
  assert.equal(one(x.db,"SELECT COUNT(*) n FROM admin_scope_grants WHERE tenant_id='tenant-x' AND revoked_at IS NULL").n,0);
  assert.equal((await lifecycle(x,'active',CONSENT)).status,409);
});

test('tenancy admin keeps an onboarded tenant compatible with the formal customer stop',async t=>{
  const x=await setup(t);assert.equal((await x.post('tenants',x.onboardBody())).status,201);
  assert.equal((await lifecycle(x,'active',CONSENT)).status,200);
  const customer={issuer:ISSUER,subject:'tenant-x-admin',expiresAt:NOW+60000,csrfExpiresAt:NOW+60000};
  const s={tenant:'tenant-x',installation:'inst-x',environment:'synthetic'},repo=new FleetRepository(x.db,()=>NOW,{tenant:'tenant-x',globalLimits:true});
  const stopped=await requestTenantStop({stop_id:crypto.randomUUID(),confirm_tenant:'tenant-x',reason_code:'SERVICE_TERMINATED',return_delete_ref:'ret-1',delete_after:NOW+86400000},x.env,s,repo,customer,crypto.randomUUID(),NOW);
  assert.equal(stopped.data.code,'stop_recorded');
  const before=contractOf(x);assert.equal(before.state,'stopping');
  for(const target of ['active','revoked'])assert.equal((await lifecycle(x,target,target==='active'?CONSENT:{})).status,409,target);
  assert.deepEqual(contractOf(x),before,'the pending stop is not disturbed');
});

test('tenancy admin console lists tenants and renders detail forms with audit',async t=>{
  const x=await setup(t);assert.equal((await x.post('tenants',x.onboardBody())).status,201);
  const list=await x.get('/tenancy');assert.equal(list.status,200);const lhtml=await list.text();
  assert.ok(lhtml.includes('tenant-x'));assert.ok(lhtml.includes('data-api="/admin/v1/tenancy/tenants"'));assert.ok(lhtml.includes('data-tenancy="true"'));
  const detail=await x.get('/tenancy/tenant-x');assert.equal(detail.status,200);const dhtml=await detail.text();
  for(const route of ['members','grants','grants/revoke','contracts/lifecycle'])assert.ok(dhtml.includes(`data-api="/admin/v1/tenancy/${route}"`),route);
  assert.ok(dhtml.includes('tenant-x-admin'));
  assert.equal((await x.get('/tenancy/ghost')).status,404);
  assert.ok(one(x.db,"SELECT COUNT(*) n FROM audit_events WHERE action='CONSOLE_VIEWED' AND resource_id IN ('tenancy','tenant-x','ghost')").n>=3);
});

test('tenancy admin failed mutations leave no audit or dedupe rows',async t=>{
  const x=await setup(t);assert.equal((await x.post('tenants',x.onboardBody())).status,201);
  const audits=()=>one(x.db,"SELECT COUNT(*) n FROM audit_events WHERE action LIKE 'TENANCY_%' AND action!='TENANCY_TENANT_ONBOARDED'").n;
  const requests=()=>one(x.db,'SELECT COUNT(*) n FROM tenancy_admin_requests').n;
  assert.equal(audits(),0);assert.equal(requests(),1);
  assert.equal((await x.post('grants/revoke',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',grant_id:crypto.randomUUID()})).status,409);
  assert.equal((await x.post('grants',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',issuer:ISSUER,subject:'nobody',installation_id:'inst-x',permission:'fleet.read',ttl_days:5})).status,409);
  assert.equal(audits(),0);assert.equal(requests(),1);
});

test('tenancy admin is closed while customer support is disabled and never lists the operator tenant',async t=>{
  const x=await setup(t);assert.equal((await x.post('tenants',x.onboardBody())).status,201);
  const list=await(await x.get()).text();assert.ok(list.includes('href="/tenancy"'));assert.ok(!list.includes('/tenancy/self'));
  assert.equal((await x.get('/tenancy/self')).status,404);
  x.env.CUSTOMER_ENABLED='false';
  assert.equal((await x.get()).status,400);assert.equal((await x.post('tenants',x.onboardBody({tenant_id:'tenant-z'}))).status,400);
  assert.equal(one(x.db,"SELECT COUNT(*) n FROM tenants WHERE tenant_id='tenant-z'").n,0);
});

test('tenancy admin detail shows no device data and offers only operations valid for the contract state',async t=>{
  const x=await setup(t);assert.equal((await x.post('tenants',x.onboardBody({display_name:'<img src=x>'}))).status,201);
  const device=crypto.randomUUID();x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('tenant-x',?,'inst-x','synthetic','secret-alias','pending',?)").run(device,NOW);
  const html=async()=>(await x.get('/tenancy/tenant-x')).text(),targets=h=>[...h.matchAll(/name="target" value="([a-z]+)"/g)].map(m=>m[1]);
  const draft=await html();assert.ok(!draft.includes('<img')&&!draft.includes(device)&&!draft.includes('secret-alias'));assert.deepEqual(targets(draft),['active','revoked']);
  x.db.sqlite.exec('PRAGMA ignore_check_constraints=ON');
  for(const state of ['active','stopping','revoked','retention']) {
    x.db.sqlite.prepare('UPDATE tenant_contracts SET state=? WHERE tenant_id=?').run(state,'tenant-x');
    const h=await html();assert.deepEqual(targets(h),[],state);assert.equal(h.includes('data-api="/admin/v1/tenancy/grants"'),state==='active',state);
  }
});

test('tenancy admin records changes in the customer audit and accepts a retry after the page is reloaded',async t=>{
  const x=await setup(t),body=x.onboardBody();assert.equal((await x.post('tenants',body)).status,201);
  const audit=one(x.db,"SELECT actor_kind,actor_id,result FROM audit_events WHERE tenant_id='tenant-x' AND action='TENANCY_TENANT_ONBOARDED'");
  assert.deepEqual({...audit},{actor_kind:'system',actor_id:'operator',result:'onboarded'});
  assert.equal((await lifecycle(x,'active',CONSENT)).status,200);
  assert.equal((await x.post('members',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',issuer:ISSUER,subject:'op-9',action:'grant',role:'auditor'})).status,200);
  const page=await x.get('/tenants/tenant-x/inst-x/audit','tenant-x-admin');assert.equal(page.status,200);const shown=await page.text();
  for(const text of ['TENANCY_TENANT_ONBOARDED','TENANCY_CONTRACT_LIFECYCLE','/tenants/tenant-x/inst-x/tenancy/op-9'])assert.ok(shown.includes(text),text);
  assert.ok(!shown.includes(OWNER),'the customer sees that the operator acted, not who');
  const saved=one(x.db,'SELECT commit_id FROM tenancy_admin_requests WHERE request_id=?',body.request_id).commit_id;
  assert.equal(one(x.db,"SELECT COUNT(*) n FROM request_commits WHERE tenant_id='self' AND request_id=?",saved).n,1);
  const csrf=await csrfToken(x.env,{issuer:ISSUER,subject:OWNER},NOW-1000);
  assert.equal((await x.worker.fetch(await x.req('/admin/v1/tenancy/tenants',{method:'POST',body:{...body,csrf}}),x.env)).status,200);
});

test('tenancy admin activates only while a customer administrator can still stop the contract',async t=>{
  const x=await setup(t);assert.equal((await x.post('tenants',x.onboardBody())).status,201);
  const member=(subject,action,role)=>x.post('members',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',issuer:ISSUER,subject,action,...(role?{role}:{})});
  const grant=(subject,permission)=>x.post('grants',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',issuer:ISSUER,subject,installation_id:'inst-x',permission,ttl_days:5});
  assert.equal((await member('tenant-x-admin','revoke')).status,200);assert.equal((await lifecycle(x,'active',CONSENT)).status,409);
  assert.equal((await member('watcher','grant','auditor')).status,200);
  assert.equal((await grant('watcher','lifecycle.manage')).status,409,'a role that cannot use the permission is refused');assert.equal((await grant('watcher','audit.read')).status,200);
  assert.equal((await member('next-admin','grant','tenant_admin')).status,200);
  assert.equal((await grant('next-admin','lifecycle.manage')).status,200);assert.equal((await lifecycle(x,'active',CONSENT)).status,409,'the stop form also needs fleet.read');
  assert.equal((await grant('next-admin','fleet.read')).status,200);assert.equal((await lifecycle(x,'active',CONSENT)).status,200);
  const page=await x.get('/tenants/tenant-x/inst-x/','next-admin');assert.equal(page.status,200);assert.ok((await page.text()).includes('data-stop="true"'));
});
