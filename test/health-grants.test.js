import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, fleetDatabase, fleetEnv, accessFixture } from './support.js';
import { createConsole } from '../fleet/console.js';
import { csrfToken } from '../fleet/access.js';

const ISSUER='https://synthetic.cloudflareaccess.com',OWNER='synthetic-owner',REALM='synthetic-realm-1',DAY=86400000,HOUR=3600000;
const GRANT=`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,revoked_at,created_at)
  VALUES(?,?,?,?,?,'synthetic','installation',NULL,?,1,?,?,?,NULL,?)`;

async function setup(t,{contract=true,realm=true}={}) {
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  const env={...fleetEnv(db),CUSTOMER_ENABLED:'true',REALM_EPOCH:REALM};
  const run=(sql,...args)=>db.sqlite.prepare(sql).run(...args),all=(sql,...args)=>db.sqlite.prepare(sql).all(...args).map(r=>({...r}));
  if(realm)run('UPDATE realm_settings SET initialized=1,realm_epoch=?,quarantine=0 WHERE realm_id=1',REALM);
  if(contract)run("INSERT INTO tenant_contracts(tenant_id,created_at,updated_at) VALUES('self',?,?)",NOW,NOW);
  // 顧客1件。発行したgrantで実際に一覧へ出ることを確かめる。
  run("INSERT INTO tenants VALUES('t-a')");run("INSERT INTO installations VALUES('t-a','main','synthetic','Synthetic')");
  run(`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
    VALUES('t-a','active','c','versions-process-public-inventory-v1',?,?,'a','m','n','i','s','r','b',0,?,?)`,NOW-1,NOW+60*DAY,NOW,NOW);
  const jwt=await accessFixture(env),controller=createConsole(()=>now,jwt.fetcher);
  const token=sub=>jwt.token({sub,exp:Math.floor(now/1000)+3600,nbf:Math.floor(now/1000)-1});
  const view=async(path,{sub=OWNER,e=env}={})=>controller.fetch(new Request('https://console.invalid'+path,{headers:{'cf-access-jwt-assertion':await token(sub)}}),e);
  const post=async(path,body,{sub=OWNER,e=env,csrf,tenant='self'}={})=>controller.fetch(new Request('https://console.invalid'+path,{method:'POST',headers:{'content-type':'application/json','cf-access-jwt-assertion':await token(sub),origin:'https://console.invalid'},
    body:JSON.stringify({...body,csrf:csrf??await csrfToken(e,{issuer:ISSUER,subject:sub},now,tenant)})}),e);
  const grants=()=>all("SELECT * FROM admin_scope_grants WHERE permission='fleet.health.read' ORDER BY created_at,grant_id");
  const audits=action=>all('SELECT resource_id FROM audit_events WHERE tenant_id=? AND action=?','self',action).map(r=>r.resource_id);
  return {db,env,run,all,view,post,grants,audits,advance:ms=>{now+=ms;},time:()=>now};
}
const issue='/admin/v1/access/health-grants',revoke=issue+'/revoke';

test('HEALTH-GRANT page shows the state, the issue form and the nav entry under the Console CSP, only when customer scope is on',async t=>{
  const x=await setup(t),r=await x.view('/access');assert.equal(r.status,200);const html=await r.text();
  for(const text of ['全顧客の閲覧権限','権限なし',`data-api="${issue}"`,'<option value="8h">8時間</option>','<option value="30d">30日</option>','発行する','発行した記録はありません。','href="/access" aria-current="page"'])assert.ok(html.includes(text),text);
  assert.ok(!html.includes(revoke));assert.doesNotMatch(html,/style="|<img|data:/);assert.ok(r.headers.get('content-security-policy').includes("default-src 'none'"));assert.equal(r.headers.get('cache-control'),'no-store');
  assert.equal(x.all("SELECT COUNT(*) n FROM audit_events WHERE action='CONSOLE_VIEWED' AND resource_id='access'")[0].n,1);
  assert.ok((await(await x.view('/')).text()).includes('href="/access"'));assert.ok((await(await x.view('/tenants')).text()).includes('href="/access"'));
  const off={...x.env,CUSTOMER_ENABLED:undefined};
  assert.equal((await x.view('/access',{e:off})).status,400);assert.ok(!(await(await x.view('/',{e:off})).text()).includes('href="/access"'));
  assert.equal((await x.post(issue,{duration:'8h'},{e:off})).status,403);assert.equal(x.grants().length,0);
});

test('HEALTH-GRANT issue writes one self grant bound to the current epochs, and the portfolio then lists every customer',async t=>{
  const x=await setup(t);assert.ok(!(await(await x.view('/tenants')).text()).includes('t-a / main'));
  const r=await x.post(issue,{duration:'8h'});assert.equal(r.status,201);const body=await r.json();
  assert.deepEqual(x.grants().map(({grant_id,created_at,...rest})=>rest),[{tenant_id:'self',issuer:ISSUER,subject:OWNER,installation_id:'self',environment:'synthetic',scope_kind:'installation',device_id:null,
    permission:'fleet.health.read',policy_epoch:1,realm_epoch:REALM,not_before:NOW,expires_at:NOW+8*HOUR,revoked_at:null}]);
  assert.equal(body.code,'granted');assert.equal(body.grant_id,x.grants()[0].grant_id);assert.equal(body.expires_at,NOW+8*HOUR);assert.deepEqual(x.audits('FLEET_HEALTH_GRANTED'),[body.grant_id]);
  const list=await(await x.view('/tenants')).text();assert.ok(list.includes('t-a / main')&&list.includes('全顧客の接続先'));
  const page=await(await x.view('/access')).text();
  for(const text of ['有効','残り8時間','接続先一覧','発行し直す','失効する',`value="${body.grant_id}"`,'自分のgrant（1件）'])assert.ok(page.includes(text),text);
  // 期限が過ぎれば通らない。
  x.advance(8*HOUR+1000);assert.ok(!(await(await x.view('/tenants')).text()).includes('t-a / main'));assert.ok((await(await x.view('/access')).text()).includes('期限切れ'));
});

test('HEALTH-GRANT issuing again replaces the current grant, and only listed durations and fields are accepted',async t=>{
  const x=await setup(t);
  for(const body of [{duration:'90d'},{duration:8},{},{duration:'8h',subject:'someone-else'},{duration:'8h',hours:9999}])assert.equal((await x.post(issue,body)).status,400,JSON.stringify(body));
  assert.equal(x.grants().length,0);
  assert.equal((await x.post(issue,{duration:'24h'})).status,201);x.advance(HOUR);assert.equal((await x.post(issue,{duration:'30d'})).status,201);
  const rows=x.grants();assert.equal(rows.length,2);
  assert.equal(rows[0].revoked_at,NOW+HOUR);assert.equal(rows[1].revoked_at,null);assert.equal(rows[1].expires_at,NOW+HOUR+30*DAY);
  assert.ok((await(await x.view('/tenants')).text()).includes('t-a / main'));
});

test('HEALTH-GRANT revoke ends the access at once and is recorded; a second or foreign revoke changes nothing',async t=>{
  const x=await setup(t),{grant_id}=await(await x.post(issue,{duration:'7d'})).json();
  // 他の担当者のgrantは失効できない。
  x.run("INSERT INTO admin_memberships VALUES('self',?,'other-owner','operator_owner',1)",ISSUER);x.run(GRANT,'self','11111111-1111-4111-8111-111111111111',ISSUER,'other-owner','self','fleet.health.read',REALM,NOW-1,NOW+DAY,NOW-1);
  assert.equal((await x.post(revoke,{grant_id:'11111111-1111-4111-8111-111111111111'})).status,409);
  assert.equal((await x.post(revoke,{grant_id:'not-a-uuid'})).status,400);assert.equal((await x.post(revoke,{grant_id,extra:1})).status,400);
  x.advance(60000);const r=await x.post(revoke,{grant_id});assert.equal(r.status,200);assert.deepEqual(await r.json().then(b=>b.code),'revoked');
  const mine=x.grants().find(g=>g.grant_id===grant_id);assert.equal(mine.revoked_at,NOW+60000);assert.equal(x.grants().find(g=>g.subject==='other-owner').revoked_at,null);
  assert.deepEqual(x.audits('FLEET_HEALTH_GRANT_REVOKED'),[grant_id]);
  assert.ok(!(await(await x.view('/tenants')).text()).includes('t-a / main'));
  assert.equal((await x.post(revoke,{grant_id})).status,409);
  const page=await(await x.view('/access')).text();assert.ok(page.includes('権限なし')&&page.includes('失効')&&page.includes('自分のgrant（1件）'),'only my own history is shown');
});

test('HEALTH-GRANT cannot be issued without CSRF, by a non-owner, from a customer scope, or before the realm and self contract are ready',async t=>{
  const x=await setup(t);
  assert.equal((await x.post(issue,{duration:'8h'},{csrf:'forged'})).status,403);
  // 自社のoperator_owner以外。
  x.run("INSERT INTO admin_memberships VALUES('self',?,'synthetic-auditor','auditor',1)",ISSUER);
  assert.equal((await x.post(issue,{duration:'8h'},{sub:'synthetic-auditor'})).status,403);assert.equal((await x.view('/access',{sub:'synthetic-auditor'})).status,403);
  // 顧客scopeの管理者が同じ経路を呼んでも、自社のgrantは作れない。
  x.run("INSERT INTO admin_memberships VALUES('t-a',?,'customer-admin','tenant_admin',1)",ISSUER);
  x.run(GRANT,'t-a',crypto.randomUUID(),ISSUER,'customer-admin','main','fleet.manage',REALM,NOW-1,NOW+DAY,NOW);
  assert.ok([400,403].includes((await x.post('/tenants/t-a/main'+issue,{duration:'8h'},{sub:'customer-admin',tenant:'t-a'})).status));
  assert.equal(x.grants().length,0);
  x.run('UPDATE realm_settings SET quarantine=1 WHERE realm_id=1');assert.notEqual((await x.post(issue,{duration:'8h'})).status,201);assert.equal(x.grants().length,0);
  const bare=await setup(t,{contract:false});
  const page=await(await bare.view('/access')).text();assert.ok(page.includes('自社契約の行なし')&&page.includes('この状態では発行できません。')&&!page.includes(`data-api="${issue}"`));
  assert.equal((await bare.post(issue,{duration:'8h'})).status,409);assert.equal(bare.grants().length,0);
});

test('HEALTH-GRANT a grant whose policy epoch moved is shown as invalid and can be issued again',async t=>{
  const x=await setup(t);assert.equal((await x.post(issue,{duration:'7d'})).status,201);
  x.run("UPDATE tenant_contracts SET policy_epoch=policy_epoch+1 WHERE tenant_id='self'");
  const page=await(await x.view('/access')).text();assert.ok(page.includes('無効（epoch変更）')&&page.includes('権限なし')&&page.includes('発行する'));
  assert.ok(!(await(await x.view('/tenants')).text()).includes('t-a / main'));
  x.advance(1000);assert.equal((await x.post(issue,{duration:'8h'})).status,201);assert.equal(x.grants().at(-1).policy_epoch,2);assert.equal(x.grants()[0].revoked_at,NOW+1000);
  assert.ok((await(await x.view('/tenants')).text()).includes('t-a / main'));
});
