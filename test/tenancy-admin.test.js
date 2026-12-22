import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, fleetDatabase, fleetEnv, accessFixture } from './support.js';
import { createConsole } from '../fleet/console.js';
import { csrfToken } from '../fleet/access.js';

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
  const onboardBody=(over={})=>({request_id:crypto.randomUUID(),tenant_id:'tenant-x',installation_id:'inst-x',environment:'production',display_name:'Synthetic tenant',admin_issuer:ISSUER,admin_subject:'tenant-x-admin',permissions:['fleet.read','fleet.manage'],ttl_days:30,...over});
  return {db,env,jwt,worker,req,post,get,onboardBody};
}
const one=(db,sql,...args)=>db.sqlite.prepare(sql).get(...args);
const all=(db,sql,...args)=>db.sqlite.prepare(sql).all(...args);

test('tenancy admin onboard creates the tenant bundle and replays idempotently',async t=>{
  const x=await setup(t),body=x.onboardBody();
  const r=await x.post('tenants',body);assert.equal(r.status,201);const data=await r.json();
  assert.equal(data.code,'tenant_onboarded');assert.equal(data.tenant_id,'tenant-x');assert.equal(data.installation_id,'inst-x');assert.equal(data.grant_ids.length,2);
  assert.equal(one(x.db,'SELECT state FROM tenant_contracts WHERE tenant_id=?','tenant-x').state,'draft');
  const member=one(x.db,'SELECT role,active FROM admin_memberships WHERE tenant_id=? AND subject=?','tenant-x','tenant-x-admin');
  assert.equal(member.role,'tenant_admin');assert.equal(member.active,1);
  const grants=all(x.db,'SELECT * FROM admin_scope_grants WHERE tenant_id=? ORDER BY permission','tenant-x');
  assert.equal(grants.length,2);
  for(const g of grants){assert.equal(g.realm_epoch,x.env.REALM_EPOCH);assert.equal(g.policy_epoch,1);assert.equal(g.scope_kind,'installation');assert.equal(g.device_id,null);assert.equal(g.revoked_at,null);assert.ok(g.expires_at>g.not_before);assert.equal(g.environment,'production');}
  assert.deepEqual(grants.map(g=>g.permission),['fleet.manage','fleet.read']);
  assert.ok(one(x.db,"SELECT COUNT(*) n FROM audit_events WHERE tenant_id='self' AND action='TENANCY_TENANT_ONBOARDED' AND resource_id='tenant-x'").n>=1);
  const strip=({request_id,...rest})=>rest;
  const again=await x.post('tenants',body);assert.equal(again.status,200);assert.deepEqual(strip(await again.json()),strip(data));
  assert.equal(one(x.db,'SELECT COUNT(*) n FROM tenants WHERE tenant_id=?','tenant-x').n,1);
  assert.equal(one(x.db,'SELECT COUNT(*) n FROM admin_scope_grants WHERE tenant_id=?','tenant-x').n,2);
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

test('tenancy admin adds installations and manages membership roles',async t=>{
  const x=await setup(t);assert.equal((await x.post('tenants',x.onboardBody())).status,201);
  const inst={request_id:crypto.randomUUID(),tenant_id:'tenant-x',installation_id:'inst-y',environment:'staging',display_name:'Second installation'};
  assert.equal((await x.post('installations',inst)).status,201);
  assert.equal(one(x.db,'SELECT environment FROM installations WHERE tenant_id=? AND installation_id=?','tenant-x','inst-y').environment,'staging');
  assert.equal((await x.post('installations',inst)).status,200);
  assert.equal((await x.post('installations',{...inst,request_id:crypto.randomUUID()})).status,409);
  const grant=await x.post('members',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',issuer:ISSUER,subject:'op-1',action:'grant',role:'support_operator'});
  assert.equal(grant.status,200);assert.equal((await grant.json()).code,'member_granted');
  assert.equal(one(x.db,'SELECT role FROM admin_memberships WHERE tenant_id=? AND subject=?','tenant-x','op-1').role,'support_operator');
  assert.equal((await x.post('members',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',issuer:ISSUER,subject:'op-1',action:'grant',role:'auditor'})).status,200);
  assert.equal(one(x.db,'SELECT role FROM admin_memberships WHERE tenant_id=? AND subject=?','tenant-x','op-1').role,'auditor');
  assert.equal((await x.post('members',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',issuer:ISSUER,subject:'op-2',action:'grant',role:'operator_owner'})).status,400);
  assert.equal((await x.post('members',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',issuer:ISSUER,subject:'ghost',action:'revoke'})).status,409);
  assert.equal((await x.post('members',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',issuer:ISSUER,subject:'op-1',action:'revoke'})).status,200);
  assert.equal(one(x.db,'SELECT active FROM admin_memberships WHERE tenant_id=? AND subject=?','tenant-x','op-1').active,0);
  assert.equal((await x.post('members',{request_id:crypto.randomUUID(),tenant_id:'self',issuer:ISSUER,subject:'op-2',action:'grant',role:'auditor'})).status,403);
  assert.equal((await x.post('grants',{request_id:crypto.randomUUID(),tenant_id:'self',issuer:ISSUER,subject:'op-2',installation_id:'self',environment:'synthetic',permission:'fleet.read',scope_kind:'installation',ttl_days:5})).status,403);
  assert.ok(one(x.db,"SELECT COUNT(*) n FROM audit_events WHERE action IN ('TENANCY_MEMBER_GRANTED','TENANCY_MEMBER_REVOKED')").n>=3);
});

test('tenancy admin issues and revokes grants bound to current policy and realm epochs',async t=>{
  const x=await setup(t);assert.equal((await x.post('tenants',x.onboardBody())).status,201);
  x.db.sqlite.exec("UPDATE tenant_contracts SET policy_epoch=7 WHERE tenant_id='tenant-x'");
  const device=crypto.randomUUID();
  x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('tenant-x',?,'inst-x','production','dev1','pending',?)").run(device,NOW);
  const issue=await x.post('grants',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',issuer:ISSUER,subject:'tenant-x-admin',installation_id:'inst-x',environment:'production',permission:'fleet.read',scope_kind:'device',device_id:device,ttl_days:10});
  assert.equal(issue.status,200);const issued=await issue.json();assert.equal(issued.code,'grant_issued');
  const g=one(x.db,'SELECT * FROM admin_scope_grants WHERE grant_id=?',issued.grant_id);
  assert.equal(g.policy_epoch,7);assert.equal(g.realm_epoch,x.env.REALM_EPOCH);assert.equal(g.scope_kind,'device');assert.equal(g.device_id,device);assert.equal(g.permission,'fleet.read');
  assert.equal((await x.post('grants',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',issuer:ISSUER,subject:'nobody',installation_id:'inst-x',environment:'production',permission:'fleet.read',scope_kind:'installation',ttl_days:10})).status,409);
  const instPost=await x.post('grants',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',issuer:ISSUER,subject:'tenant-x-admin',installation_id:'inst-x',environment:'production',permission:'fleet.read',scope_kind:'installation',ttl_days:10});
  assert.equal(instPost.status,200);const instGrant=await instPost.json();
  const installGrant=one(x.db,'SELECT * FROM admin_scope_grants WHERE grant_id=?',instGrant.grant_id);
  assert.equal(installGrant.device_id,null);assert.equal(installGrant.policy_epoch,7);
  assert.equal((await x.post('grants/revoke',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',grant_id:issued.grant_id})).status,200);
  assert.ok(one(x.db,'SELECT revoked_at FROM admin_scope_grants WHERE grant_id=?',issued.grant_id).revoked_at);
  assert.equal((await x.post('grants/revoke',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',grant_id:issued.grant_id})).status,200);
  assert.equal((await x.post('grants/revoke',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',grant_id:crypto.randomUUID()})).status,409);
  assert.ok(one(x.db,"SELECT COUNT(*) n FROM audit_events WHERE action IN ('TENANCY_GRANT_ISSUED','TENANCY_GRANT_REVOKED')").n>=3);
});

test('tenancy admin contract lifecycle enforces consent fields and consent expiry',async t=>{
  const x=await setup(t);assert.equal((await x.post('tenants',x.onboardBody())).status,201);
  const life=(target,extra={})=>x.post('contracts/lifecycle',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',target,...extra});
  const state=()=>one(x.db,'SELECT state,consent_expires_at,revoked_at FROM tenant_contracts WHERE tenant_id=?','tenant-x');
  assert.equal((await life('active')).status,400);
  assert.equal((await life('active',{consent_revision:'rev-1'})).status,400);
  assert.equal((await life('stopping')).status,409);
  const consent={consent_revision:'rev-1',consent_scope:'versions-only',administrator_ref:'admin-1',maintenance_ref:'mnt-1',notification_ref:'ntf-1',incident_ref:'inc-1',stop_ref:'stp-1',return_delete_ref:'ret-1',backup_ref:'bak-1',consented_at:NOW-1000,consent_expires_at:NOW+86400000,monthly_cost_limit_minor:1000,currency:'JPY'};
  assert.equal((await life('active',consent)).status,200);
  assert.equal(state().state,'active');
  const activated=one(x.db,'SELECT consent_revision,consent_scope,monthly_cost_limit_minor,currency FROM tenant_contracts WHERE tenant_id=?','tenant-x');
  assert.equal(activated.consent_revision,'rev-1');assert.equal(activated.currency,'JPY');
  assert.equal((await life('active')).status,409);
  assert.equal((await life('stopping',{consent_revision:'rev-1'})).status,400);
  assert.equal((await life('stopping')).status,200);assert.equal(state().state,'stopping');
  assert.equal((await life('active')).status,200);assert.equal(state().state,'active');
  assert.equal((await life('stopping')).status,200);
  x.db.sqlite.exec("UPDATE tenant_contracts SET consent_expires_at=1 WHERE tenant_id='tenant-x'");
  assert.equal((await life('active')).status,409);
  assert.equal(state().state,'stopping');
  assert.equal((await life('revoked')).status,200);assert.equal(state().state,'revoked');assert.ok(state().revoked_at);
  assert.equal((await life('active')).status,409);
  assert.equal((await x.post('contracts/lifecycle',{request_id:crypto.randomUUID(),tenant_id:'ghost',target:'revoked'})).status,404);
  assert.ok(one(x.db,"SELECT COUNT(*) n FROM audit_events WHERE action='TENANCY_CONTRACT_LIFECYCLE' AND resource_id='tenant-x'").n>=5);
});

test('tenancy admin console lists tenants and renders detail forms with audit',async t=>{
  const x=await setup(t);assert.equal((await x.post('tenants',x.onboardBody())).status,201);
  const list=await x.get('/tenancy');assert.equal(list.status,200);const lhtml=await list.text();
  assert.ok(lhtml.includes('tenant-x'));assert.ok(lhtml.includes('data-api="/admin/v1/tenancy/tenants"'));assert.ok(lhtml.includes('data-tenancy="true"'));
  const detail=await x.get('/tenancy/tenant-x');assert.equal(detail.status,200);const dhtml=await detail.text();
  for(const route of ['installations','members','grants','grants/revoke','contracts/lifecycle'])assert.ok(dhtml.includes(`data-api="/admin/v1/tenancy/${route}"`),route);
  assert.ok(dhtml.includes('tenant-x-admin'));
  assert.equal((await x.get('/tenancy/ghost')).status,404);
  assert.ok(one(x.db,"SELECT COUNT(*) n FROM audit_events WHERE action='CONSOLE_VIEWED' AND resource_id IN ('tenancy','tenant-x','ghost')").n>=3);
});

test('tenancy admin failed mutations leave no audit or dedupe rows',async t=>{
  const x=await setup(t);assert.equal((await x.post('tenants',x.onboardBody())).status,201);
  const audits=()=>one(x.db,"SELECT COUNT(*) n FROM audit_events WHERE action LIKE 'TENANCY_%' AND action!='TENANCY_TENANT_ONBOARDED'").n;
  const requests=()=>one(x.db,'SELECT COUNT(*) n FROM tenancy_admin_requests').n;
  assert.equal(audits(),0);assert.equal(requests(),1);
  assert.equal((await x.post('contracts/lifecycle',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',target:'stopping'})).status,409);
  assert.equal((await x.post('grants',{request_id:crypto.randomUUID(),tenant_id:'tenant-x',issuer:ISSUER,subject:'nobody',installation_id:'inst-x',environment:'production',permission:'fleet.read',scope_kind:'installation',ttl_days:5})).status,409);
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

test('tenancy admin detail offers only transitions valid for the current contract state',async t=>{
  const x=await setup(t);assert.equal((await x.post('tenants',x.onboardBody({display_name:'<img src=x>'}))).status,201);
  const targets=async()=>[...(await(await x.get('/tenancy/tenant-x')).text()).matchAll(/name="target" value="([a-z]+)"/g)].map(m=>m[1]);
  assert.ok(!(await(await x.get('/tenancy/tenant-x')).text()).includes('<img'));
  for(const [state,expected]of [['draft',['active','revoked']],['active',['stopping','revoked']],['stopping',['active','revoked']],['revoked',[]]]) {
    x.db.sqlite.exec('PRAGMA ignore_check_constraints=ON');x.db.sqlite.prepare('UPDATE tenant_contracts SET state=? WHERE tenant_id=?').run(state,'tenant-x');
    assert.deepEqual(await targets(),expected,state);
  }
});
