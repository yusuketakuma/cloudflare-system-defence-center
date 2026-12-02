import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { NOW, fleetDatabase, fleetEnv, accessFixture } from './support.js';
import { createConsole } from '../fleet/console.js';
import { fleetHealthGuard } from '../fleet/tenancy.js';

const ISSUER='https://synthetic.cloudflareaccess.com',OWNER='synthetic-owner',REALM='synthetic-realm-1',DAY=86400000,HOUR=3600000;
const migration=name=>readFileSync(new URL('../fleet/migrations/'+name,import.meta.url),'utf8');
const GRANT=`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,revoked_at,created_at)
  VALUES(?,?,?,?,?,'synthetic',?,?,?,1,?,?,?,NULL,?)`;

// 顧客を name → 端末の状態 で用意する。state: ok / offline / none。契約は contract で上書きできる。
async function setup(t,{grant=true,customers=[['t-a','ok'],['t-b','offline'],['t-c','none']]}={}) {
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  const env={...fleetEnv(db),CUSTOMER_ENABLED:'true',REALM_EPOCH:REALM};
  const run=(sql,...args)=>db.sqlite.prepare(sql).run(...args),get=(sql,...args)=>db.sqlite.prepare(sql).get(...args);
  run('UPDATE realm_settings SET initialized=1,realm_epoch=?,quarantine=0 WHERE realm_id=1',REALM);
  run("INSERT INTO tenant_contracts(tenant_id,created_at,updated_at) VALUES('self',?,?)",NOW,NOW);
  const devices={};
  for(const [tenant,state] of customers) {
    run('INSERT INTO tenants VALUES(?)',tenant);run("INSERT INTO installations VALUES(?,'main','synthetic','Synthetic')",tenant);
    run(`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
      VALUES(?,'active','c','versions-process-public-inventory-v1',?,?,'a','m','n','i','s','r','b',0,?,?)`,tenant,NOW-1,NOW+30*DAY,NOW,NOW);
    if(state==='none')continue;
    const contact=state==='offline'?NOW-3*DAY:NOW-60000;devices[tenant]=crypto.randomUUID();
    run("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at,last_contact_at,last_observed_at,last_clock_status,observation_status,snapshot) VALUES(?,?,'main','synthetic',?,'active',?,?,?,'ok','normal',?)",
      tenant,devices[tenant],`alias-of-${tenant}`,NOW-30*DAY,contact,contact,JSON.stringify({installed:{mcs_commit:'b'.repeat(40)},runtime:{mcs_process:'running',loaded_commit:'b'.repeat(40)},secret_marker:`marker-of-${tenant}`}));
  }
  if(grant)run(GRANT,'self','health-grant',ISSUER,OWNER,'self','installation',null,'fleet.health.read',REALM,NOW-1,NOW+8*HOUR,NOW);
  const jwt=await accessFixture(env),controller=createConsole(()=>now,jwt.fetcher);
  const view=async(path='/tenants',e=env)=>{const sub=typeof e==='string'?e:OWNER;return controller.fetch(new Request('https://console.invalid'+path,{headers:{'cf-access-jwt-assertion':await jwt.token({sub,exp:Math.floor(now/1000)+3600,nbf:Math.floor(now/1000)-1})}}),typeof e==='string'?env:e);};
  const html=async(path,e)=>{const r=await view(path,e);assert.equal(r.status,200);return r.text();};
  const audits=tenant=>get("SELECT COUNT(*) n FROM audit_events WHERE tenant_id=? AND action='FLEET_HEALTH_VIEWED'",tenant).n;
  return {db,env,run,get,view,html,audits,devices,advance:ms=>{now+=ms;}};
}

test('FLEET-HEALTH migration 0041 keeps existing grants and accepts fleet.health.read only as an installation grant in the self tenant',t=>{
  const db=fleetDatabase();t.after(()=>db.close());const run=(sql,...args)=>db.sqlite.prepare(sql).run(...args);
  // 0024を当てた直後（本番の移行前）の表へ戻してから 0041 を当てる。
  db.sqlite.exec(migration('0024_mcs_auto_rollout_permission.sql'));
  run('INSERT INTO tenants VALUES(?)','t-a');run("INSERT INTO installations VALUES('t-a','main','synthetic','Synthetic')");run("INSERT INTO admin_memberships VALUES('t-a',?,?,'support_operator',1)",ISSUER,OWNER);
  const device=crypto.randomUUID();run("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('t-a',?,'main','synthetic','mac','active',?)",device,NOW);
  const grant=(tenant,id,permission,{kind='installation',target=null,installation=tenant==='self'?'self':'main'}={})=>run(GRANT,tenant,id,ISSUER,OWNER,installation,kind,target,permission,REALM,NOW-1,NOW+HOUR,NOW);
  grant('t-a','g-install','fleet.read');grant('t-a','g-device','support.operate',{kind:'device',target:device});grant('self','g-rollout','release.rollout.manage');
  run("UPDATE admin_scope_grants SET revoked_at=? WHERE grant_id='g-device'",NOW);
  assert.throws(()=>grant('self','g-early','fleet.health.read'),/CHECK/,'the permission does not exist before 0041');
  const shape=()=>({columns:db.sqlite.prepare('PRAGMA table_info(admin_scope_grants)').all().map(c=>`${c.name}:${c.type}:${c.notnull}:${c.pk}`).join('|'),
    keys:db.sqlite.prepare('PRAGMA foreign_key_list(admin_scope_grants)').all().map(f=>`${f.table}:${f.from}->${f.to}`).sort().join('|'),
    rows:db.sqlite.prepare('SELECT * FROM admin_scope_grants ORDER BY tenant_id,grant_id').all().map(r=>({...r}))});
  const before=shape();assert.equal(before.rows.length,3);
  db.sqlite.exec(migration('0041_fleet_health_permission.sql'));
  assert.deepEqual(shape(),before);
  assert.ok(db.sqlite.prepare("SELECT 1 FROM sqlite_master WHERE type='index' AND name='admin_grant_subject'").get());
  assert.equal(db.sqlite.prepare("SELECT COUNT(*) n FROM admin_scope_grants WHERE permission='fleet.health.read'").get().n,0,'nothing is granted by the migration');
  grant('self','g-health','fleet.health.read');grant('self','g-rollout-2','release.rollout.manage');grant('t-a','g-read-2','fleet.read');
  assert.throws(()=>grant('t-a','g-customer','fleet.health.read'),/CHECK/,'a customer tenant cannot hold it');
  const selfDevice=crypto.randomUUID();run("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,'self','synthetic','mac','active',?)",selfDevice,NOW);
  assert.throws(()=>grant('self','g-device-health','fleet.health.read',{kind:'device',target:selfDevice}),/CHECK/);
  assert.throws(()=>grant('self','g-unknown','fleet.everything'),/CHECK/);
});

test('FLEET-HEALTH without the grant a self owner still sees no customer, and nothing is recorded',async t=>{
  const x=await setup(t,{grant:false}),html=await x.html('/tenants');
  assert.ok(html.includes('閲覧できる接続先はありません。'));assert.ok(!html.includes('t-a / main'));assert.equal(x.audits('self'),0);assert.equal(x.audits('t-a'),0);
});

test('FLEET-HEALTH the grant lists every customer with an active contract, worst first, reading only health',async t=>{
  const x=await setup(t,{customers:[['t-a','ok'],['t-b','offline'],['t-c','none'],['t-stopped','offline'],['t-expired','ok']]});
  x.run("UPDATE tenant_contracts SET state='stopping' WHERE tenant_id='t-stopped'");x.run("UPDATE tenant_contracts SET consented_at=?,consent_expires_at=? WHERE tenant_id='t-expired'",NOW-10,NOW-1);
  for(const at of [NOW-2*HOUR,NOW-5*HOUR])x.run('INSERT INTO contact_gaps VALUES(?,?,?,?,?)','t-a',x.devices['t-a'],crypto.randomUUID(),at-HOUR,at);
  x.run('INSERT INTO contact_gaps VALUES(?,?,?,?,?)','t-a',x.devices['t-a'],crypto.randomUUID(),NOW-3*DAY,NOW-2*DAY);
  const r=await x.view('/tenants');assert.equal(r.status,200);const html=await r.text();
  const names=[...html.matchAll(/<tr data-key="[a-z]+"><t[dh][^>]*>(t-[a-z]+) \/ main</g)].map(m=>m[1]);
  assert.deepEqual(names,['t-b','t-c','t-a'],'offline first, healthy last; stopped and expired contracts are not listed');
  for(const text of ['全顧客の接続先','途切れ（24時間）','要対応 1台','正常 1台','有効な端末なし','bbbbbbbbbbbb'])assert.ok(html.includes(text),text);
  assert.match(html,/t-a \/ main<\/t[dh]>.*?<td[^>]*>2<\/td><\/tr>/s,'two gaps ended in the last 24 hours');
  // 稼働以外は出さない: 端末ID・別名・snapshotの他の項目・顧客画面への移動先。
  for(const tenant of ['t-a','t-b']){assert.ok(!html.includes(x.devices[tenant]));assert.ok(!html.includes(`alias-of-${tenant}`));assert.ok(!html.includes(`marker-of-${tenant}`));}
  assert.ok(!html.includes('href="/tenants/t-'));assert.match(html,/<span class="tone-critical" role="img"[^>]*aria-label="t-b \/ main: 要対応 1台"/);
  assert.doesNotMatch(html,/style="|<img|data:/);assert.ok(r.headers.get('content-security-policy').includes("default-src 'none'"));assert.equal(r.headers.get('cache-control'),'no-store');
  // 権限は稼働の一覧だけ。顧客の画面は接続先ごとのgrantがなければ開けない。
  assert.equal((await x.view('/tenants/t-a/main/')).status,403);assert.equal((await x.view(`/tenants/t-a/main/devices/${x.devices['t-a']}`)).status,403);
});

test('FLEET-HEALTH each view is audited in self, and once an hour per operator in every listed customer',async t=>{
  const x=await setup(t,{customers:[['t-a','ok'],['t-b','offline'],['t-stopped','ok']]});x.run("UPDATE tenant_contracts SET state='stopping' WHERE tenant_id='t-stopped'");
  await x.html('/tenants');await x.html('/tenants');
  assert.equal(x.audits('self'),2);assert.equal(x.audits('t-a'),1);assert.equal(x.audits('t-b'),1);assert.equal(x.audits('t-stopped'),0);
  assert.deepEqual({...x.get("SELECT actor_kind,actor_id,resource_id,result FROM audit_events WHERE tenant_id='t-a' AND action='FLEET_HEALTH_VIEWED'")},{actor_kind:'admin',actor_id:OWNER,resource_id:'/tenants/t-a/main/health',result:'read'});
  // 顧客の監査担当者は、自分の接続先の監査画面でこの記録を読める。
  x.run("INSERT INTO admin_memberships VALUES('t-a',?,'customer-auditor','auditor',1)",ISSUER);x.run(GRANT,'t-a','audit-grant',ISSUER,'customer-auditor','main','installation',null,'audit.read',REALM,NOW-1,NOW+DAY,NOW);
  const audit=await x.view('/tenants/t-a/main/audit','customer-auditor');assert.equal(audit.status,200);assert.ok((await audit.text()).includes('FLEET_HEALTH_VIEWED'));
  x.advance(HOUR+1000);await x.html('/tenants');
  assert.equal(x.audits('self'),3);assert.equal(x.audits('t-a'),2);assert.equal(x.audits('t-b'),2);
});

test('FLEET-HEALTH audits a customer whose contract ends between the read and the commit, because its health is shown',async t=>{
  const x=await setup(t,{customers:[['t-a','ok'],['t-b','offline']]});
  x.db.beforeBatch=()=>x.run("UPDATE tenant_contracts SET state='stopping' WHERE tenant_id='t-b'");
  const shown=await x.html('/tenants');assert.ok(shown.includes('t-b / main'));assert.equal(x.audits('t-b'),1);assert.equal(x.audits('t-a'),1);
  x.advance(HOUR+1000);const later=await x.html('/tenants');assert.ok(!later.includes('t-b / main'));assert.equal(x.audits('t-b'),1);assert.equal(x.audits('t-a'),2);
});

test('FLEET-HEALTH counts an ongoing gap once, the way the history page does',async t=>{
  const x=await setup(t,{customers:[['t-a','ok'],['t-b','offline'],['t-c','ok']]}),count=(html,name)=>Number(html.match(new RegExp(`${name} / main</t[dh]>.*?<td[^>]*>(\\d+)</td></tr>`,'s'))[1]);
  x.run('INSERT INTO contact_gaps VALUES(?,?,?,?,?)','t-b',x.devices['t-b'],crypto.randomUUID(),NOW-5*DAY,NOW-3*DAY);
  x.run('INSERT INTO contact_gaps VALUES(?,?,?,?,?)','t-c',x.devices['t-c'],crypto.randomUUID(),NOW-2*HOUR,NOW-HOUR);
  x.run("UPDATE devices SET last_contact_at=? WHERE tenant_id='t-c'",NOW-HOUR);
  const html=await x.html('/tenants');
  assert.equal(count(html,'t-a'),0,'in contact, no gap');assert.equal(count(html,'t-b'),1,'out of contact for three days: the ongoing gap, not the one that ended earlier');
  assert.equal(count(html,'t-c'),2,'one gap ended an hour ago and another is ongoing since then');
  x.run("UPDATE devices SET last_contact_at=? WHERE tenant_id='t-c'",NOW-60000);assert.equal(count(await x.html('/tenants'),'t-c'),1,'back in contact: only the stored gap');
});

test('FLEET-HEALTH links a customer only where the operator also holds its own fleet.read grant',async t=>{
  const x=await setup(t);
  x.run("INSERT INTO admin_memberships VALUES('t-a',?,?,'support_operator',1)",ISSUER,OWNER);x.run(GRANT,'t-a','read-grant',ISSUER,OWNER,'main','installation',null,'fleet.read',REALM,NOW-1,NOW+HOUR,NOW);
  const html=await x.html('/tenants');
  assert.ok(html.includes('<a href="/tenants/t-a/main/">t-a / main</a>'));assert.ok(!html.includes('href="/tenants/t-b/'));assert.ok(html.includes('全顧客の接続先'));
  assert.equal((await x.view('/tenants/t-a/main/')).status,200);assert.equal((await x.view('/tenants/t-b/main/')).status,403);
});

test('FLEET-HEALTH is denied when the grant, membership, epochs or realm no longer hold, also between read and commit',async t=>{
  const denied=async(name,change,envChange={})=>{
    const x=await setup(t);change(x);const r=await x.view('/tenants',{...x.env,...envChange});
    assert.ok([200,403].includes(r.status),name);assert.ok(!(await r.text()).includes('t-a / main'),name);assert.equal(x.audits('self')+x.audits('t-a'),0,name);
  };
  await denied('revoked',x=>x.run("UPDATE admin_scope_grants SET revoked_at=? WHERE grant_id='health-grant'",NOW));
  await denied('expired',x=>x.run("UPDATE admin_scope_grants SET not_before=?,expires_at=? WHERE grant_id='health-grant'",NOW-10,NOW-1));
  await denied('not yet valid',x=>x.run("UPDATE admin_scope_grants SET not_before=? WHERE grant_id='health-grant'",NOW+1000));
  await denied('older realm epoch',x=>x.run("UPDATE admin_scope_grants SET realm_epoch='older-realm' WHERE grant_id='health-grant'"));
  await denied('policy epoch moved',x=>x.run("UPDATE tenant_contracts SET policy_epoch=policy_epoch+1 WHERE tenant_id='self'"));
  await denied('other environment',x=>x.run("UPDATE admin_scope_grants SET realm_epoch=realm_epoch WHERE 0"),{ENVIRONMENT:'other'});
  await denied('membership inactive',x=>x.run("UPDATE admin_memberships SET active=0 WHERE tenant_id='self'"));
  await denied('not an operator owner',x=>x.run("UPDATE admin_memberships SET role='auditor' WHERE tenant_id='self'"));
  await denied('realm quarantined',x=>x.run('UPDATE realm_settings SET quarantine=1 WHERE realm_id=1'));
  await denied('customer scope off',()=>{},{CUSTOMER_ENABLED:'false'});
  // 読取りの後、閲覧監査のcommitの直前に失効した場合も表示しない。
  await denied('revoked before commit',x=>{x.db.beforeBatch=()=>x.run("UPDATE admin_scope_grants SET revoked_at=? WHERE grant_id='health-grant'",NOW);});
  const identity={issuer:ISSUER,subject:OWNER,expiresAt:NOW+HOUR},env={ENVIRONMENT:'synthetic',CUSTOMER_ENABLED:'true',REALM_EPOCH:REALM};
  assert.equal(fleetHealthGuard(env,identity).args.length,8);
  for(const bad of [{...env,CUSTOMER_ENABLED:undefined},{...env,REALM_EPOCH:undefined},{...env,ENVIRONMENT:'Bad Env'}])assert.throws(()=>fleetHealthGuard(bad,identity),e=>e.status===403);
  assert.throws(()=>fleetHealthGuard(env,{issuer:ISSUER,subject:'',expiresAt:NOW}),e=>e.status===403);
});

test('FLEET-HEALTH pages 500 installations at a time and keeps the totals over all of them',async t=>{
  const customers=[...Array.from({length:501},(_,i)=>[`a${String(i).padStart(3,'0')}`,'none']),['z-offline','offline']];
  const x=await setup(t,{customers}),first=await x.html('/tenants'),second=await x.html('/tenants/-/2');
  const rows=html=>[...html.matchAll(/<tr data-key="[a-z]+">/g)].length;
  assert.equal(rows(first),500);assert.equal(rows(second),2);assert.ok(first.includes('接続先（502件中 500件）'));assert.ok(first.includes('次の500件'));assert.ok(second.includes('前の500件'));
  assert.match(first,/<tr data-key="critical"><t[dh][^>]*>z-offline \/ main</);
  for(const html of [first,second])assert.ok(html.includes('全顧客の接続先'));
});

test('FLEET-HEALTH leaves no customer audit row for installations beyond the row limit',async t=>{
  const x=await setup(t,{customers:Array.from({length:5001},(_,i)=>[`a${String(i).padStart(4,'0')}`,'none'])}),html=await x.html('/tenants');
  assert.ok(html.includes('接続先（5000件中 500件・上限まで表示）'));
  assert.equal(x.get("SELECT COUNT(*) n FROM audit_events WHERE tenant_id!='self' AND action='FLEET_HEALTH_VIEWED'").n,5000);
  assert.equal(x.audits('a4999'),1);assert.equal(x.audits('a5000'),0,'not read, not shown, not recorded');
  assert.ok(!(await x.html('/tenants/-/10')).includes('a5000 / main'));
});

test('FLEET-HEALTH keeps counting a finished gap after its device is suspended or revoked',async t=>{
  const x=await setup(t,{customers:[['t-a','ok']]});
  x.run('INSERT INTO contact_gaps VALUES(?,?,?,?,?)','t-a',x.devices['t-a'],crypto.randomUUID(),NOW-3*HOUR,NOW-2*HOUR);
  const count=async()=>Number((await x.html('/tenants')).match(/t-a \/ main<\/t[dh]>.*?<td[^>]*>(\d+)<\/td><\/tr>/s)[1]);
  assert.equal(await count(),1);x.run("UPDATE devices SET state='revoked' WHERE tenant_id='t-a'");assert.equal(await count(),1);
});
