import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, fleetDatabase, fleetEnv, accessFixture } from './support.js';
import { createConsole } from '../fleet/console.js';
import { csrfToken } from '../fleet/access.js';
import { CUSTOMER_CONSENT } from '../fleet/ingest.js';
import { NOTIFICATION_CONSENT } from '../fleet/notifications.js';

const ISSUER='https://synthetic.cloudflareaccess.com';
const PREFIX='/tenants/tenant-a/installation-a';
const run=(db,sql,...args)=>db.sqlite.prepare(sql).run(...args);
async function setup(t) {
  const db=fleetDatabase();t.after(()=>db.close());const env={...fleetEnv(db),CUSTOMER_ENABLED:'true',REALM_EPOCH:'synthetic-realm-1',INVENTORY_ENABLED:'true'};
  run(db,'UPDATE realm_settings SET initialized=1,realm_epoch=?,quarantine=0 WHERE realm_id=1',env.REALM_EPOCH);
  const devices={};
  for(const tenant of ['tenant-a','tenant-b']) {
    const installation=tenant==='tenant-a'?'installation-a':'installation-b';
    run(db,'INSERT INTO tenants VALUES(?)',tenant);run(db,"INSERT INTO installations VALUES(?,?,'synthetic','Synthetic installation')",tenant,installation);
    run(db,`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
      VALUES(?,'active','synthetic-consent','versions-process-public-inventory-v1',?,?,'synthetic-admin-ref','synthetic-maintenance-ref','synthetic-notification-ref','synthetic-incident-ref','synthetic-stop-ref','synthetic-return-ref','synthetic-backup-ref',0,?,?)`,tenant,NOW-1,NOW+86400000,NOW,NOW);
    for(const [subject,role]of [['synthetic-support','support_operator'],['synthetic-admin','tenant_admin'],['synthetic-auditor','auditor']])run(db,'INSERT INTO admin_memberships VALUES(?,?,?,?,1)',tenant,ISSUER,subject,role);
    const id=crypto.randomUUID();devices[tenant]=id;
    run(db,"INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,?,'synthetic',?,'active',?)",tenant,id,installation,tenant==='tenant-a'?'SYNTHETIC_VISIBLE':'SYNTHETIC_OTHER_TENANT',NOW);
  }
  const hidden=crypto.randomUUID();run(db,"INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('tenant-a',?,'installation-a','synthetic','SYNTHETIC_HIDDEN_DEVICE','pending',?)",hidden,NOW);
  const otherEnvironment=crypto.randomUUID();run(db,"INSERT INTO installations VALUES('tenant-a','installation-test','other','Synthetic other environment')");
  run(db,"INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('tenant-a',?,'installation-test','other','SYNTHETIC_OTHER_ENV','pending',?)",otherEnvironment,NOW);
  const grant=({subject='synthetic-support',permission='fleet.read',device=devices['tenant-a'],installation='installation-a',environment='synthetic',kind='device',tenant='tenant-a'}={})=>{
    const id=crypto.randomUUID();run(db,'INSERT INTO admin_scope_grants VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,?)',tenant,id,ISSUER,subject,installation,environment,kind,kind==='device'?device:null,permission,1,env.REALM_EPOCH,NOW-1,NOW+3600000,NOW);return id;
  };
  const jwt=await accessFixture(env),controller=createConsole(()=>NOW,jwt.fetcher);
  const get=async(path='',subject='synthetic-support',headers={})=>controller.fetch(new Request('https://console.invalid'+PREFIX+path,{headers:{'cf-access-jwt-assertion':await jwt.token({sub:subject}),...headers}}),env);
  const post=async(path,body,subject='synthetic-admin')=>controller.fetch(new Request('https://console.invalid'+PREFIX+path,{method:'POST',headers:{'content-type':'application/json',origin:'https://console.invalid','cf-access-jwt-assertion':await jwt.token({sub:subject})},body:JSON.stringify({...body,csrf:await csrfToken(env,{issuer:ISSUER,subject},NOW,'tenant-a')})}),env);
  const inventory=(device=devices['tenant-a'],tenant='tenant-a')=>{
    const snapshot={schema_version:'sdc.inventory.v1',runtime:{mode:'hermes',python_version:'3.14.0'},complete:true,coverage:'complete',fetched_at:NOW,source_revision:'a'.repeat(40),hash:'b'.repeat(64),packages:[{ecosystem:'PyPI',name:'synthetic-public',version:'1.0.0',public:true}],lock_discrepancies:[],lock_complete:false,excluded_counts:{},collection_failed:false};
    run(db,"INSERT INTO inventory_snapshots VALUES(?,?,?,?,1,'{}',?,?,1,'complete',?)",tenant,device,crypto.randomUUID(),snapshot.hash,NOW,NOW,JSON.stringify(snapshot));
    run(db,'INSERT INTO vulnerability_findings(tenant_id,device_id,finding_id,finding,updated_at) VALUES(?,?,?,?,?)',tenant,device,'synthetic-finding',JSON.stringify({source:'OSV',source_id:'<script>SYNTHETIC_FINDING</script>',aliases:['CVE-2026-12345'],known_exploited:false,package:{ecosystem:'PyPI',name:'synthetic-public',unexpected:'SYNTHETIC_EXCLUDED_FIELD'},version:'1.0.0',version_match:'candidate',exposure:'unknown',intel_health:'fresh',resolution:'open',unexpected:'SYNTHETIC_EXCLUDED_FIELD'}),NOW);
  };
  const target=({tenant='tenant-a',installation=tenant==='tenant-a'?'installation-a':'installation-b',environment='synthetic',device=null,reference='synthetic-notification-ref',alternate='SYNTHETIC_ALTERNATE_REF'}={})=>{
    const id=crypto.randomUUID();run(db,'INSERT INTO notification_targets(tenant_id,target_id,installation_id,environment,device_id,notification_ref,alternate_ref,enabled) VALUES(?,?,?,?,?,?,?,1)',tenant,id,installation,environment,device,reference,alternate);return id;
  };
  const notice=({tenant='tenant-a',device=devices[tenant],installation=tenant==='tenant-a'?'installation-a':'installation-b',target_id,state='unknown'}={})=>{
    const id=crypto.randomUUID(),finding=crypto.randomUUID().replaceAll('-','').padEnd(64,'0');
    run(db,`INSERT INTO notification_outbox(tenant_id,device_id,notice_id,installation_id,environment,target_id,policy_revision,policy_epoch,realm_epoch,finding_id,state_generation,reminder,payload,payload_hash,state,created_at,updated_at,last_code)
      VALUES(?,?,?,?,'synthetic',?,1,1,?,?,?,1,'{}',?,?,?, ?,?)`,tenant,device,id,installation,target_id,env.REALM_EPOCH,finding,'a'.repeat(64),'b'.repeat(64),state,NOW,NOW,{unknown:'DELIVERY_UNKNOWN',failed:'DELIVERY_FAILED',accepted:'DELIVERY_ACCEPTED'}[state]);return id;
  };
  return {db,env,devices,hidden,otherEnvironment,grant,jwt,controller,get,post,inventory,target,notice};
}

test('R3 Console lists only device grants and keeps all navigation inside the customer prefix',async t=>{
  const x=await setup(t);x.grant();const r=await x.get('/devices');assert.equal(r.status,200);const html=await r.text();
  assert.ok(html.includes('SYNTHETIC_VISIBLE'));assert.ok(!html.includes('SYNTHETIC_HIDDEN_DEVICE'));assert.ok(!html.includes('SYNTHETIC_OTHER_TENANT'));assert.ok(!html.includes('SYNTHETIC_OTHER_ENV'));
  assert.ok(html.includes(PREFIX+'/devices/'));assert.ok(!html.includes('href="/devices'));assert.ok(!html.includes('data-api="/admin'));
  assert.equal(r.headers.get('cache-control'),'no-store');assert.ok(r.headers.get('content-security-policy').includes("default-src 'none'"));
});

test('R3 Console unrelated tenant device environment and unknown IDs share scope denial',async t=>{
  const x=await setup(t);x.grant();
  for(const path of ['/devices/'+x.hidden,'/devices/'+x.otherEnvironment,'/devices/'+x.devices['tenant-b'],'/devices/'+crypto.randomUUID()]) {
    const r=await x.get(path);assert.equal(r.status,403);assert.equal((await r.json()).code,'SCOPE_DENIED');
  }
  const foreign=await x.controller.fetch(new Request('https://console.invalid/tenants/tenant-b/installation-b/devices',{headers:{'cf-access-jwt-assertion':await x.jwt.token({sub:'synthetic-support'})}}),x.env);
  assert.equal(foreign.status,403);
  const wrongEnvironment=await x.controller.fetch(new Request('https://console.invalid/tenants/tenant-a/installation-test/devices',{headers:{'cf-access-jwt-assertion':await x.jwt.token({sub:'synthetic-support'})}}),x.env);
  assert.equal(wrongEnvironment.status,403);
});

test('R3 Console self owner is never promoted to a customer owner and customer switch is required',async t=>{
  const x=await setup(t);assert.equal((await x.get('/devices','synthetic-owner')).status,403);
  x.env.CUSTOMER_ENABLED='false';assert.equal((await x.get('/devices')).status,403);
});

test('R3 Console auditor and support mutation forms are hidden and forged POST is denied',async t=>{
  const x=await setup(t);
  for(const subject of ['synthetic-support','synthetic-auditor']) {
    x.grant({subject});x.grant({subject,permission:'fleet.manage'});
    const html=await(await x.get('/devices/'+x.devices['tenant-a'],subject)).text();assert.ok(!html.includes('data-api='));
    assert.equal((await x.post('/admin/v1/devices/revoke',{device_id:x.devices['tenant-a'],confirm_device_id:x.devices['tenant-a']},subject)).status,403);
  }
  assert.equal(x.db.sqlite.prepare("SELECT state FROM devices WHERE tenant_id='tenant-a' AND device_id=?").get(x.devices['tenant-a']).state,'active');
});

test('R3 Console current tenant admin can mutate only the granted target',async t=>{
  const x=await setup(t);x.grant({subject:'synthetic-admin',permission:'fleet.manage'});x.grant({subject:'synthetic-admin'});
  const html=await(await x.get('/devices/'+x.devices['tenant-a'],'synthetic-admin')).text();assert.ok(html.includes('data-api="'+PREFIX+'/admin/v1/devices/revoke"'));
  assert.equal((await x.post('/admin/v1/devices/revoke',{device_id:x.hidden,confirm_device_id:x.hidden})).status,403);
  assert.equal((await x.post('/admin/v1/devices/revoke',{device_id:x.devices['tenant-a'],confirm_device_id:x.devices['tenant-a']})).status,200);
  assert.equal(x.db.sqlite.prepare("SELECT state FROM devices WHERE tenant_id='tenant-b'").get().state,'active');
});

test('R3 Console customer stop requires its own grant and returns the same bounded receipt after revocation',async t=>{
  const x=await setup(t);
  run(x.db,'DELETE FROM devices WHERE device_id=?',x.otherEnvironment);
  run(x.db,"DELETE FROM installations WHERE tenant_id='tenant-a' AND installation_id='installation-test'");
  x.grant({subject:'synthetic-admin',kind:'installation'});
  const body={stop_id:crypto.randomUUID(),confirm_tenant:'tenant-a',reason_code:'CONSENT_WITHDRAWN',return_delete_ref:null,delete_after:null};
  assert.equal((await x.post('/admin/v1/tenant/stop',body)).status,403);
  x.grant({subject:'synthetic-admin',permission:'lifecycle.manage',kind:'installation'});
  const html=await(await x.get('/','synthetic-admin')).text();
  assert.ok(html.includes('data-stop="true"'));assert.ok(html.includes(PREFIX+'/admin/v1/tenant/stop'));
  const r=await x.post('/admin/v1/tenant/stop',body);assert.equal(r.status,202,JSON.stringify(await r.clone().json()));const receipt=await r.json();
  assert.equal(receipt.code,'stop_recorded');assert.equal(receipt.stop_id,body.stop_id);
  const replay=await(await x.post('/admin/v1/tenant/stop',body)).json();
  for(const key of ['code','stop_id','policy_epoch','release_request_id'])assert.equal(replay[key],receipt[key]);
  assert.equal(x.db.sqlite.prepare("SELECT state FROM tenant_contracts WHERE tenant_id='tenant-a'").get().state,'stopping');
  assert.equal(x.db.sqlite.prepare("SELECT state FROM devices WHERE tenant_id='tenant-b'").get().state,'active');
  assert.equal((await x.get('/devices','synthetic-admin')).status,403);
  assert.equal((await x.post('/admin/v1/tenant/stop',{...body,reason_code:'SERVICE_TERMINATED'})).status,409);
  run(x.db,"UPDATE admin_memberships SET active=0 WHERE tenant_id='tenant-a' AND subject='synthetic-admin'");
  assert.equal((await x.post('/admin/v1/tenant/stop',body)).status,403);
});

test('R3 Console grant revocation inside mutation CAS prevents changes and audit success',async t=>{
  const x=await setup(t),id=x.grant({subject:'synthetic-admin',permission:'fleet.manage'});
  x.db.beforeBatch=async()=>run(x.db,'UPDATE admin_scope_grants SET revoked_at=? WHERE grant_id=?',NOW,id);
  assert.equal((await x.post('/admin/v1/devices/revoke',{device_id:x.devices['tenant-a'],confirm_device_id:x.devices['tenant-a']})).status,403);
  assert.equal(x.db.sqlite.prepare("SELECT state FROM devices WHERE tenant_id='tenant-a' AND device_id=?").get(x.devices['tenant-a']).state,'active');
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM audit_events WHERE tenant_id='tenant-a' AND action='DEVICE_REVOKED'").get().n,0);
});

test('R3 Console customer enrollment stores separate consent and realm with prefix safe forms',async t=>{
  const x=await setup(t);x.grant({subject:'synthetic-admin',kind:'installation',permission:'fleet.manage'});x.grant({subject:'synthetic-admin',kind:'installation'});
  const r=await x.post('/admin/v1/enrollments',{alias:'Synthetic enrollment'});assert.equal(r.status,201);
  const row=x.db.sqlite.prepare("SELECT installation_id,environment,consent_revision,realm_epoch FROM enrollments WHERE tenant_id='tenant-a'").get();
  assert.equal(row.installation_id,'installation-a');assert.equal(row.environment,'synthetic');assert.equal(row.consent_revision,CUSTOMER_CONSENT);assert.equal(row.realm_epoch,x.env.REALM_EPOCH);
  const html=await(await x.get('/enrollments','synthetic-admin')).text();assert.ok(html.includes('data-api="'+PREFIX+'/admin/v1/enrollments"'));assert.ok(!html.includes('data-api="/admin'));
  const enrollment=x.db.sqlite.prepare("SELECT enrollment_id FROM enrollments WHERE tenant_id='tenant-a'").get().enrollment_id;
  run(x.db,"UPDATE enrollments SET state='claimed',device_id=?,fingerprint=?,pending_expires_at=? WHERE enrollment_id=?",x.hidden,'f'.repeat(64),NOW+86400000,enrollment);
  assert.equal((await x.post('/admin/v1/enrollments/approve',{enrollment_id:enrollment,fingerprint:'f'.repeat(16)})).status,200);
  assert.equal(x.db.sqlite.prepare('SELECT state FROM enrollments WHERE enrollment_id=?').get(enrollment).state,'admin_approved');
  assert.equal((await x.post('/admin/v1/enrollments/reject',{enrollment_id:enrollment})).status,200);
  assert.equal(x.db.sqlite.prepare('SELECT state FROM devices WHERE device_id=?').get(x.hidden).state,'revoked');
  assert.equal(x.db.sqlite.prepare('SELECT state FROM devices WHERE device_id=?').get(x.devices['tenant-a']).state,'active');
});

test('R3 Console enrollment approval rejects a different installation or environment uniformly',async t=>{
  const x=await setup(t);x.grant({subject:'synthetic-admin',kind:'installation',permission:'fleet.manage'});
  const enrollment=crypto.randomUUID();
  run(x.db,`INSERT INTO enrollments(tenant_id,enrollment_id,installation_id,environment,alias,token_hash,issued_at,token_expires_at,state,device_id,fingerprint,pending_expires_at,consent_revision,realm_epoch)
    VALUES('tenant-a',?,'installation-test','other','Synthetic other enrollment','synthetic-token-hash',?,?,'claimed',?,?,?, ?,?)`,enrollment,NOW,NOW+900000,x.otherEnvironment,'f'.repeat(64),NOW+86400000,CUSTOMER_CONSENT,x.env.REALM_EPOCH);
  for(const id of [enrollment,crypto.randomUUID()]) {
    const r=await x.post('/admin/v1/enrollments/approve',{enrollment_id:id,fingerprint:'f'.repeat(16)});assert.equal(r.status,403);assert.equal((await r.json()).code,'SCOPE_DENIED');
  }
});

test('R3 Console inventory reads are scoped and escape untrusted advisory identifiers',async t=>{
  const x=await setup(t);x.inventory();x.grant({permission:'inventory.read'});
  const html=await(await x.get('/devices/'+x.devices['tenant-a']+'/inventory')).text();
  assert.ok(html.includes('CVE-2026-12345'));assert.ok(html.includes('不明（情報源: unavailable）'));assert.ok(!html.includes('当該カタログに記載なし'));
  run(x.db,"INSERT INTO intelligence_status VALUES('tenant-a',?,'KEV',?,?,?,'synthetic-revision','fresh',NULL)",x.devices['tenant-a'],NOW,NOW,'b'.repeat(64));
  const update=known=>run(x.db,"UPDATE vulnerability_findings SET finding=? WHERE tenant_id='tenant-a' AND finding_id='synthetic-finding'",JSON.stringify({source:'OSV',source_id:'CVE-2026-99999',known_exploited:known,resolution:'open'}));
  update(true);let fresh=await(await x.get('/devices/'+x.devices['tenant-a']+'/inventory')).text();assert.ok(fresh.includes('CVE-2026-99999'));assert.ok(fresh.includes('>あり</td>'));
  update(false);fresh=await(await x.get('/devices/'+x.devices['tenant-a']+'/inventory')).text();assert.ok(fresh.includes('当該カタログに記載なし'));

  assert.ok(html.includes('&lt;script&gt;SYNTHETIC_FINDING&lt;/script&gt;'));assert.ok(!html.includes('<script>SYNTHETIC_FINDING'));
  assert.ok(!html.includes('data-api='));
  assert.equal((await x.get('/devices/'+x.hidden+'/inventory')).status,403);
});

test('R3 Console inventory and policy reads recheck grants in every primary SELECT',async t=>{
  const x=await setup(t);x.inventory();const id=x.grant({permission:'inventory.read'}),prepare=x.db.prepare.bind(x.db);let changed=false;
  x.db.prepare=sql=>{if(!changed&&sql.includes('SELECT snapshot_id,snapshot_hash,snapshot')){changed=true;run(x.db,'UPDATE admin_scope_grants SET revoked_at=? WHERE grant_id=?',NOW,id);}return prepare(sql);};
  const html=await(await x.get('/devices/'+x.devices['tenant-a']+'/inventory')).text();
  assert.equal(changed,true);assert.ok(!html.includes('SYNTHETIC_FINDING'));assert.ok(!html.includes('synthetic-public'));
});

test('R3 Console listings cannot read rows after membership changes between admission and SELECT',async t=>{
  const x=await setup(t);x.grant();const prepare=x.db.prepare.bind(x.db);let changed=false;
  x.db.prepare=sql=>{if(!changed&&sql.includes('SELECT d.* FROM devices d')){changed=true;run(x.db,"UPDATE admin_memberships SET active=0 WHERE tenant_id='tenant-a' AND subject='synthetic-support'");}return prepare(sql);};
  const r=await x.get('/devices');assert.equal(changed,true);assert.equal(r.status,403);assert.ok(!(await r.text()).includes('SYNTHETIC_VISIBLE'));
});

test('R3 Console export contains only granted fixed DTO fields and never a public cached URL',async t=>{
  const x=await setup(t);x.inventory();x.grant({permission:'export.read'});const r=await x.get('/export');assert.equal(r.status,200);
  const value=await r.json();assert.equal(value.devices.length,1);assert.equal(value.devices[0].device.device_id,x.devices['tenant-a']);assert.equal(value.scope.tenant,'tenant-a');
  assert.ok(!JSON.stringify(value).includes('SYNTHETIC_EXCLUDED_FIELD'));assert.ok(!JSON.stringify(value).includes(x.hidden));assert.ok(!JSON.stringify(value).includes(x.devices['tenant-b']));
  assert.equal(r.headers.get('cache-control'),'no-store');assert.ok(r.headers.get('content-disposition').includes('csdc-export.json'));
  run(x.db,"UPDATE admin_scope_grants SET revoked_at=? WHERE permission='export.read'",NOW);assert.equal((await x.get('/export')).status,403);
});

test('R3 Console audit includes only scoped device enrollment and exact installation prefix records',async t=>{
  const x=await setup(t);x.grant({permission:'audit.read'});
  for(const [tenant,resource,result]of [['tenant-a',x.devices['tenant-a'],'SYNTHETIC_AUDIT_ALLOWED'],['tenant-a',x.hidden,'SYNTHETIC_AUDIT_HIDDEN'],['tenant-b',x.devices['tenant-b'],'SYNTHETIC_AUDIT_OTHER']])
    run(x.db,"INSERT INTO audit_events(tenant_id,audit_id,actor_kind,actor_id,action,resource_id,result,created_at) VALUES(?,?,'device','synthetic-actor','SYNTHETIC',?,?,?)",tenant,crypto.randomUUID(),resource,result,NOW);
  const html=await(await x.get('/audit')).text();assert.ok(html.includes('SYNTHETIC_AUDIT_ALLOWED'));assert.ok(!html.includes('SYNTHETIC_AUDIT_HIDDEN'));assert.ok(!html.includes('SYNTHETIC_AUDIT_OTHER'));
});

test('R3 Console audit installation identifiers with underscores are not LIKE wildcards',async t=>{
  const x=await setup(t);run(x.db,"INSERT INTO installations VALUES('tenant-a','installation_a','synthetic','Synthetic underscore installation')");
  x.grant({permission:'audit.read',kind:'installation',installation:'installation_a'});
  for(const [resource,result]of [['/tenants/tenant-a/installation_a/devices','SYNTHETIC_EXACT_PREFIX'],[PREFIX+'/devices','SYNTHETIC_WILDCARD_OTHER']])
    run(x.db,"INSERT INTO audit_events(tenant_id,audit_id,actor_kind,actor_id,action,resource_id,result,created_at) VALUES('tenant-a',?,'admin','synthetic-actor','SYNTHETIC',?,?,?)",crypto.randomUUID(),resource,result,NOW);
  const r=await x.controller.fetch(new Request('https://console.invalid/tenants/tenant-a/installation_a/audit',{headers:{'cf-access-jwt-assertion':await x.jwt.token({sub:'synthetic-support'})}}),x.env);
  assert.equal(r.status,200);const html=await r.text();assert.ok(html.includes('SYNTHETIC_EXACT_PREFIX'));assert.ok(!html.includes('SYNTHETIC_WILDCARD_OTHER'));
});

test('R3 Console overview audit trend counts only records inside the granted installation',async t=>{
  const x=await setup(t);x.grant();x.grant({permission:'audit.read',kind:'installation'});
  const event=resource=>run(x.db,"INSERT INTO audit_events(tenant_id,audit_id,actor_kind,actor_id,action,resource_id,result,created_at) VALUES('tenant-a',?,'device','synthetic-actor','SYNTHETIC',?,'SYNTHETIC',?)",crypto.randomUUID(),resource,NOW);
  for(let i=0;i<2;i++)event(x.devices['tenant-a']);
  for(let i=0;i<5;i++)event(x.otherEnvironment);
  for(let i=0;i<4;i++)event('/tenants/tenant-a/installation-test/devices');
  const html=await(await x.get('/')).text();
  // 許可範囲内は端末の2件とこの閲覧自体の記録1件。別installationの9件を件数へ混ぜない。
  assert.equal(/監査イベント数（直近14日）[\s\S]*?最大 (\d+)件/.exec(html)?.[1],'3');
});

test('R3 Console audit hour heatmap counts only records inside the granted installation',async t=>{
  const x=await setup(t);x.grant();x.grant({permission:'audit.read',kind:'installation'});
  const event=resource=>run(x.db,"INSERT INTO audit_events(tenant_id,audit_id,actor_kind,actor_id,action,resource_id,result,created_at) VALUES('tenant-a',?,'device','synthetic-actor','SYNTHETIC',?,'SYNTHETIC',?)",crypto.randomUUID(),resource,NOW);
  for(let i=0;i<2;i++)event(x.devices['tenant-a']);
  for(let i=0;i<5;i++)event(x.otherEnvironment);
  for(let i=0;i<4;i++)event('/tenants/tenant-a/installation-test/devices');
  const html=await(await x.get('/audit')).text();
  // 許可範囲内は端末の2件とこの閲覧自体の記録1件。別installationの9件を時間帯の件数へ混ぜない。
  assert.equal(/監査イベント数（直近7日・時間帯別）[\s\S]*?最大 (\d+)件（JST）/.exec(html)?.[1],'3');
});

test('R3 Console quarantine stale realm unknown routes HEAD and Range cannot bypass authority',async t=>{
  const x=await setup(t);x.grant();
  assert.equal((await x.get('/unknown')).status,400);assert.equal((await x.get('/devices',undefined,{range:'bytes=0-1'})).status,400);
  assert.equal((await x.controller.fetch(new Request('https://console.invalid'+PREFIX+'/devices',{method:'HEAD',headers:{'cf-access-jwt-assertion':x.jwt.jwt}}),x.env)).status,400);
  run(x.db,'UPDATE realm_settings SET quarantine=1 WHERE realm_id=1');assert.equal((await x.get('/devices')).status,403);
  run(x.db,"UPDATE realm_settings SET quarantine=0,realm_epoch='synthetic-other-realm' WHERE realm_id=1");assert.equal((await x.get('/devices')).status,403);
});

test('R3 Console notification policy uses its scoped POST route and only current agreed targets',async t=>{
  const x=await setup(t);x.env.NOTIFICATIONS_ENABLED='true';
  x.grant({subject:'synthetic-admin'});x.grant({subject:'synthetic-admin',permission:'notification.send'});
  const target=x.target(),otherDevice=x.target({device:x.hidden}),oldAgreement=x.target({reference:'synthetic-old-agreement'});
  const html=await(await x.get('/devices/'+x.devices['tenant-a'],'synthetic-admin')).text();
  assert.ok(html.includes('data-api="'+PREFIX+'/admin/v1/notifications/policy"'));assert.ok(html.includes('data-notification="true"'));
  assert.ok(html.includes('value="'+target+'"'));assert.ok(!html.includes('value="'+otherDevice+'"'));assert.ok(!html.includes('value="'+oldAgreement+'"'));
  assert.ok(html.includes("if(form.dataset.notification)b.enabled=b.enabled==='true'"));
  const response=await x.post('/admin/v1/notifications/policy',{device_id:x.devices['tenant-a'],target_id:target,enabled:true,consent_revision:NOTIFICATION_CONSENT});
  assert.equal(response.status,200,JSON.stringify(await response.clone().json()));
  const policy=x.db.sqlite.prepare("SELECT target_id,enabled,consent_revision,realm_epoch FROM notification_policies WHERE tenant_id='tenant-a' AND device_id=?").get(x.devices['tenant-a']);
  assert.equal(policy.target_id,target);assert.equal(policy.enabled,1);assert.equal(policy.consent_revision,NOTIFICATION_CONSENT);assert.equal(policy.realm_epoch,x.env.REALM_EPOCH);
});

test('R3 Console notification mutations deny support auditor foreign devices and unagreed targets',async t=>{
  const x=await setup(t);x.env.NOTIFICATIONS_ENABLED='true';
  x.grant({subject:'synthetic-admin',permission:'notification.send'});
  const target=x.target(),foreign=x.target({tenant:'tenant-b'}),otherDevice=x.target({device:x.hidden}),old=x.target({reference:'synthetic-old-agreement'});
  const body={device_id:x.devices['tenant-a'],target_id:target,enabled:true,consent_revision:NOTIFICATION_CONSENT};
  for(const subject of ['synthetic-support','synthetic-auditor']) {
    x.grant({subject,permission:'notification.send'});
    assert.equal((await x.post('/admin/v1/notifications/policy',body,subject)).status,403);
  }
  for(const device of [x.hidden,x.otherEnvironment,x.devices['tenant-b'],crypto.randomUUID()])assert.equal((await x.post('/admin/v1/notifications/policy',{...body,device_id:device})).status,403);
  for(const target_id of [foreign,otherDevice,old,crypto.randomUUID()])assert.equal((await x.post('/admin/v1/notifications/policy',{...body,target_id})).status,403);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM notification_policies').get().n,0);
});

test('R3 Console fleet readers see failed and unknown notices with agreed alternate references without success claims',async t=>{
  const x=await setup(t);x.env.NOTIFICATIONS_ENABLED='true';x.grant();
  const target=x.target({alternate:'SYNTHETIC_ALTERNATE_<ref>'}),foreign=x.target({tenant:'tenant-b',alternate:'SYNTHETIC_FOREIGN_ALTERNATE'});
  for(const state of ['unknown','failed','accepted'])x.notice({target_id:target,state});
  x.notice({tenant:'tenant-b',target_id:foreign});
  const response=await x.get('/devices/'+x.devices['tenant-a']);assert.equal(response.status,200);const html=await response.text();
  assert.ok(html.includes('<li>結果不明 / '));assert.ok(html.includes('未達（代替連絡が必要）'));assert.ok(html.includes('送信先受付（既読未確認）'));
  assert.ok(html.includes('SYNTHETIC_ALTERNATE_&lt;ref&gt;'));assert.ok(!html.includes('SYNTHETIC_FOREIGN_ALTERNATE'));assert.ok(!html.includes('送信成功'));assert.ok(!html.includes('data-notification="true"'));
  assert.equal(response.headers.get('cache-control'),'no-store');
  assert.equal((await x.get('/devices/'+x.devices['tenant-b'])).status,403);
});

test('R3 Console notice primary reads cannot retain a revoked fleet read grant',async t=>{
  const x=await setup(t),grant=x.grant(),target=x.target({alternate:'SYNTHETIC_RACE_ALTERNATE'});x.notice({target_id:target});
  const prepare=x.db.prepare.bind(x.db);let revoked=false;
  x.db.prepare=text=>{if(!revoked&&text.includes('SELECT n.notice_id')){revoked=true;run(x.db,'UPDATE admin_scope_grants SET revoked_at=? WHERE grant_id=?',NOW,grant);}return prepare(text);};
  const html=await(await x.get('/devices/'+x.devices['tenant-a'])).text();
  assert.equal(revoked,true);assert.ok(!html.includes('SYNTHETIC_RACE_ALTERNATE'));assert.ok(!html.includes('<li>結果不明 / '));
});

test('R3 Console overview telemetry stays within device-scoped grants',async t=>{
  const x=await setup(t);x.grant();
  const sections=commit=>JSON.stringify({release:{schema_version:'sdc.telemetry.release.v1',runtime_mode:'standalone',installed_commit:commit},errors:{schema_version:'sdc.telemetry.errors.v1',window_seconds:3600,total:1,by_source:[{source:'extract_loop_error',count:1}],truncated:0}});
  const visibleCommit='a'.repeat(40),hiddenCommit='b'.repeat(40);
  run(x.db,"INSERT INTO device_telemetry_reports VALUES('tenant-a',?,?,1,?,?,?,?)",x.devices['tenant-a'],crypto.randomUUID(),NOW,NOW,'0'.repeat(64),sections(visibleCommit));
  run(x.db,"INSERT INTO device_telemetry_reports VALUES('tenant-a',?,?,1,?,?,?,?)",x.hidden,crypto.randomUUID(),NOW,NOW,'0'.repeat(64),sections(hiddenCommit));
  const response=await x.get('/');assert.equal(response.status,200);
  const html=await response.text();
  assert.ok(html.includes('テレメトリ集計'));assert.ok(html.includes(visibleCommit.slice(0,12)));
  assert.ok(!html.includes(hiddenCommit.slice(0,12)),'hidden device telemetry must not reach a device-scoped overview');
});

test('R3 Console overview aggregates attention and pending enrollments and gates export links by export.read',async t=>{
  const x=await setup(t);x.grant();x.grant({kind:'installation'});
  run(x.db,'UPDATE devices SET last_contact_at=? WHERE tenant_id=? AND device_id=?',NOW-90000001,'tenant-a',x.devices['tenant-a']);
  run(x.db,"INSERT INTO enrollments(tenant_id,enrollment_id,installation_id,environment,alias,token_hash,issued_at,token_expires_at,state,consent_revision,realm_epoch) VALUES('tenant-a',?,'installation-a','synthetic','SYNTHETIC_PENDING_ENROLL','synthetic-token-hash',?,?,'issued','synthetic-consent',?)",crypto.randomUUID(),NOW,NOW+900000,x.env.REALM_EPOCH);
  const html=await(await x.get('/')).text();
  assert.ok(html.includes('要確認'));assert.ok(html.includes('SYNTHETIC_VISIBLE'));assert.ok(html.includes('端末登録 1件'));
  assert.ok(html.includes(`href="${PREFIX}/enrollments"`));assert.ok(!html.includes(`href="${PREFIX}/export"`));
  const devices=await(await x.get('/devices')).text();assert.ok(!devices.includes('要確認'));assert.ok(!devices.includes(`href="${PREFIX}/export"`));
  x.grant({permission:'export.read'});
  assert.ok((await(await x.get('/')).text()).includes(`href="${PREFIX}/export"`));
  assert.ok((await(await x.get('/devices')).text()).includes(`href="${PREFIX}/export"`));
  const detail=await(await x.get('/devices/'+x.devices['tenant-a'])).text();
  assert.ok(detail.includes(`href="${PREFIX}/devices/${x.devices['tenant-a']}/export"`));
});

test('R3 portfolio lists only installations the identity can read now, worst first, and records each view in that tenant',async t=>{
  const x=await setup(t);
  const portfolio=async(path='/tenants',subject='synthetic-support',init={})=>x.controller.fetch(new Request('https://console.invalid'+path,{...init,headers:{'cf-access-jwt-assertion':await x.jwt.token({sub:subject})}}),x.env);
  const views=()=>x.db.sqlite.prepare("SELECT tenant_id,resource_id FROM audit_events WHERE action='CONSOLE_VIEWED' ORDER BY tenant_id").all().map(r=>`${r.tenant_id} ${r.resource_id}`);
  let r=await portfolio();assert.equal(r.status,200);let html=await r.text();
  assert.ok(html.includes('閲覧できる接続先はありません'));assert.ok(!html.includes('tenant-a')&&!html.includes('tenant-b'));assert.deepEqual(views(),[]);
  assert.equal(r.headers.get('cache-control'),'no-store');assert.ok(r.headers.get('content-security-policy').includes("default-src 'none'"));assert.doesNotMatch(html,/style="|<img|data:/);

  // A device-scope grant shows that installation with only the granted device counted.
  x.grant();html=await(await portfolio()).text();
  assert.ok(html.includes('href="/tenants/tenant-a/installation-a/"'));assert.ok(!html.includes('tenant-b')&&!html.includes('installation-test')&&!html.includes('SYNTHETIC'));
  assert.match(html,/承認待ちの端末<\/p><p class="kpi-value">0</);assert.deepEqual(views(),['tenant-a /tenants/tenant-a/installation-a/summary']);
  // An installation grant also counts the pending device; another tenant appears only with its own current grant.
  x.grant({kind:'installation'});html=await(await portfolio()).text();assert.match(html,/承認待ちの端末<\/p><p class="kpi-value">1</);
  const other=x.grant({kind:'installation',tenant:'tenant-b',installation:'installation-b'});
  run(x.db,"UPDATE devices SET last_contact_at=?,last_clock_status='ok',snapshot=? WHERE tenant_id='tenant-a' AND state='active'",NOW,JSON.stringify({installed:{mcs_commit:'a'.repeat(40)},runtime:{mcs_process:'running',loaded_commit:'b'.repeat(40)}}));
  run(x.db,"UPDATE devices SET last_contact_at=? WHERE tenant_id='tenant-b'",NOW-2*86400000);
  html=await(await portfolio()).text();
  assert.ok(html.includes('tenant-b / installation-b')&&html.indexOf('>tenant-b / installation-b</a>')<html.indexOf('>tenant-a / installation-a</a>'),'the installation needing action comes first');
  assert.match(html,/要対応の接続先<\/p><p class="kpi-value">1</);assert.ok(html.includes('class="tiles"')&&html.includes('class="mini"'));
  assert.ok(views().includes('tenant-b /tenants/tenant-b/installation-b/summary'));
  // Fleet-wide facts come only from the rows already read: deployed version, a version not yet loaded, and how long this identity's own grant lasts.
  assert.ok(html.includes('<code>aaaaaaaaaaaa</code>')&&html.includes('未反映')&&html.includes('id="versions"'));assert.match(html,/<th scope="col">閲覧期限<\/th>/);assert.match(html,/残り\d+(?:分|時間|日)/);
  assert.match(html,/<tr data-key="critical">[\s\S]*?tenant-b \/ installation-b/);assert.ok(html.includes('data-filter-key="critical"')&&html.includes('data-csv'));
  assert.match(html,/href="\/tenants" aria-current="page"/);assert.ok(!html.includes('href="/devices"')&&!html.includes('href="/"'),'no link into a scope this identity was not shown to hold');

  // Revocation, a stopped contract and other identities fall out of the list without any trace of the tenant.
  run(x.db,'UPDATE admin_scope_grants SET revoked_at=? WHERE tenant_id=? AND grant_id=?',NOW,'tenant-b',other);
  html=await(await portfolio()).text();assert.ok(!html.includes('tenant-b')&&html.includes('tenant-a / installation-a'));
  assert.ok(!(await(await portfolio('/tenants','synthetic-auditor')).text()).includes('tenant-a'));
  const before=views().length;run(x.db,"UPDATE tenant_contracts SET state='stopping' WHERE tenant_id='tenant-a'");
  html=await(await portfolio()).text();assert.ok(html.includes('閲覧できる接続先はありません')&&!html.includes('tenant-a'));assert.equal(views().length,before,'a denied installation is neither shown nor recorded as viewed');

  assert.equal((await portfolio('/tenants/-/2')).status,200);
  for(const path of ['/tenants/','/tenants/-/0','/tenants/-/x'])assert.equal((await portfolio(path)).status,403,path);
  assert.equal((await portfolio('/tenants','synthetic-support',{method:'POST',body:'{}'})).status,400);
  assert.equal((await x.controller.fetch(new Request('https://console.invalid/tenants',{headers:{'cf-access-jwt-assertion':await x.jwt.token({sub:'synthetic-support'})}}),{...x.env,CUSTOMER_ENABLED:'false'})).status,403);
});
