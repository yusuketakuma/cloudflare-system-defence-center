import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, fleetDatabase, fleetEnv, accessFixture } from './support.js';
import { createConsole } from '../fleet/console.js';

const ISSUER='https://synthetic.cloudflareaccess.com',SUBJECT='synthetic-support',DAY=86400000;
// 接続先を name → 端末の状態 で用意する。state: ok / offline / stopped / stale / pending / none。
async function setup(t,tenants) {
  const db=fleetDatabase();t.after(()=>db.close());const env={...fleetEnv(db),CUSTOMER_ENABLED:'true',REALM_EPOCH:'synthetic-realm-1'};
  const run=(sql,...args)=>db.sqlite.prepare(sql).run(...args);
  run('UPDATE realm_settings SET initialized=1,realm_epoch=?,quarantine=0 WHERE realm_id=1',env.REALM_EPOCH);
  for(const [tenant,state] of tenants) {
    run('INSERT INTO tenants VALUES(?)',tenant);run("INSERT INTO installations VALUES(?,'main','synthetic','Synthetic')",tenant);
    run(`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
      VALUES(?,'active','c','versions-process-public-inventory-v1',?,?,'a','m','n','i','s','r','b',0,?,?)`,tenant,NOW-1,NOW+DAY,NOW,NOW);
    run('INSERT INTO admin_memberships VALUES(?,?,?,?,1)',tenant,ISSUER,SUBJECT,'support_operator');
    run('INSERT INTO admin_scope_grants VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,?)',tenant,crypto.randomUUID(),ISSUER,SUBJECT,'main','synthetic','installation',null,'fleet.read',1,env.REALM_EPOCH,NOW-1,NOW+3600000,NOW);
    if(state==='none')continue;
    // observed: 通信は正常で正常観測だけが古い。unknown: プロセスの報告なし。revoked: 失効した端末だけ。
    const contact=state==='pending'?null:state==='offline'?NOW-3*DAY:state==='stale'?NOW-5*3600000:NOW-60000,observed=state==='observed'?NOW-20*60000:contact;
    run("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at,last_contact_at,last_observed_at,last_clock_status,observation_status,snapshot) VALUES(?,?,'main','synthetic','mac',?,?,?,?,'ok','normal',?)",
      tenant,crypto.randomUUID(),state==='pending'?'pending':state==='revoked'?'revoked':'active',NOW-30*DAY,contact,observed,JSON.stringify(state==='unknown'?{}:{runtime:{mcs_process:state==='stopped'?'stopped':'running'}}));
  }
  const jwt=await accessFixture(env),controller=createConsole(()=>NOW,jwt.fetcher);
  const view=async path=>controller.fetch(new Request('https://console.invalid'+path,{headers:{'cf-access-jwt-assertion':await jwt.token({sub:SUBJECT})}}),env);
  const html=async path=>{const r=await view(path);assert.equal(r.status,200);return r.text();};
  const names=async path=>[...(await html(path)).matchAll(/<a href="\/tenants\/([a-z0-9-]+)\/main\/">/g)].map(m=>m[1]);
  return {db,env,run,view,html,names};
}

test('R3 portfolio orders every readable installation by severity across pages, not just inside one page',async t=>{
  // 名前順では最後になる接続先に重い状態を置く。1ページ48件なので、名前順のページ分けなら2ページ目に落ちる。
  const tenants=[...Array.from({length:50},(_,i)=>[`a${String(i).padStart(2,'0')}`,'ok']),['z-offline','offline'],['z-stopped','stopped'],['z-stale','stale'],['z-pending','pending'],['z-none','none']];
  const x=await setup(t,tenants),first=await x.names('/tenants'),second=await x.names('/tenants/-/2');
  assert.equal(first.length,48);assert.equal(second.length,7);assert.equal(new Set([...first,...second]).size,55,'each installation appears exactly once');
  assert.deepEqual(first.slice(0,5),['z-offline','z-stopped','z-stale','z-pending','z-none']);
  assert.ok(second.every(name=>name.startsWith('a')));
});

test('R3 portfolio candidates drop out with the membership, contract, policy epoch or realm epoch',async t=>{
  const x=await setup(t,[['t-member','offline'],['t-contract','offline'],['t-policy','offline'],['t-realm','offline'],['t-ok','ok']]);
  assert.deepEqual(await x.names('/tenants'),['t-contract','t-member','t-policy','t-realm','t-ok']);
  x.run("UPDATE admin_memberships SET active=0 WHERE tenant_id='t-member'");x.run("UPDATE tenant_contracts SET state='stopping' WHERE tenant_id='t-contract'");
  x.run("UPDATE tenant_contracts SET policy_epoch=policy_epoch+1 WHERE tenant_id='t-policy'");x.run("UPDATE admin_scope_grants SET realm_epoch='older-realm' WHERE tenant_id='t-realm'");
  assert.deepEqual(await x.names('/tenants'),['t-ok']);
});

test('R3 portfolio ranks with the same rule the page shows: late observation, unknown process and revoked-only installations',async t=>{
  const tenants=[...Array.from({length:50},(_,i)=>[`a${String(i).padStart(2,'0')}`,'ok']),['z-observed','observed'],['z-unknown','unknown'],['z-revoked','revoked']];
  const x=await setup(t,tenants),first=await x.names('/tenants'),second=await x.names('/tenants/-/2');
  assert.deepEqual(first.slice(0,3),['z-observed','z-unknown','z-revoked']);assert.ok(second.every(name=>name.startsWith('a')));
  const html=await x.html('/tenants');assert.match(html,/z-observed \/ main<\/a><\/td><td[^>]*><span class="pill tone-warning/);assert.match(html,/z-revoked \/ main<\/a><\/td><td[^>]*><span class="pill tone-neutral/);
});

test('R3 portfolio shows the earlier of the grant and the contract consent as the viewing deadline',async t=>{
  const x=await setup(t,[['t-a','ok']]);x.run("UPDATE tenant_contracts SET consent_expires_at=? WHERE tenant_id='t-a'",NOW+30*60000);
  const html=await x.html('/tenants');assert.ok(html.includes('残り30分'));assert.ok(!html.includes('残り1時間'));
});

test('R3 portfolio and device list re-check every device grant they read when the view is recorded',async t=>{
  const x=await setup(t,[['t-a','none']]);x.run("DELETE FROM admin_scope_grants WHERE tenant_id='t-a'");
  const ids=[crypto.randomUUID(),crypto.randomUUID()];
  for(const [i,id] of ids.entries()) {
    x.run("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at,last_contact_at,last_observed_at,last_clock_status,observation_status,snapshot) VALUES('t-a',?,'main','synthetic','mac',?,?,?,?,'ok','normal',?)",
      id,i?'active':'suspended',NOW-30*DAY+i,NOW-60000,NOW-60000,JSON.stringify({runtime:{mcs_process:'running'}}));
    x.run('INSERT INTO admin_scope_grants VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,?)','t-a',`device-grant-${i}`,ISSUER,SUBJECT,'main','synthetic','device',id,'fleet.read',1,x.env.REALM_EPOCH,NOW-1,NOW+3600000,NOW);
  }
  assert.deepEqual(await x.names('/tenants'),['t-a']);
  assert.equal((await x.view('/tenants/t-a/main/devices')).status,200);
  // 2台目（先頭ではない端末）のgrantが、読取りとcommitの間に失効する。
  const revokeOlder=()=>{x.db.beforeBatch=()=>x.run("UPDATE admin_scope_grants SET revoked_at=? WHERE grant_id='device-grant-0'",NOW);};
  revokeOlder();assert.deepEqual(await x.names('/tenants'),[]);
  x.run("UPDATE admin_scope_grants SET revoked_at=NULL WHERE grant_id='device-grant-0'");
  revokeOlder();assert.equal((await x.view('/tenants/t-a/main/devices')).status,403);
});
