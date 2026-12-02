import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, fleetDatabase, fleetEnv, accessFixture } from './support.js';
import { createConsole, freshness, deviceView, jst } from '../fleet/console.js';
import { csrfToken } from '../fleet/access.js';

async function setup(t) {
  const db=fleetDatabase();t.after(()=>db.close());const env=fleetEnv(db),jwt=await accessFixture(env),worker=createConsole(()=>NOW,jwt.fetcher);
  const req=(path,{method='GET',token=jwt.jwt,origin='https://console.invalid',body,host='console.invalid'}={})=>new Request('https://'+host+path,{method,headers:{'cf-access-jwt-assertion':token,origin,'content-type':'application/json'},...(body===undefined?{}:{body:JSON.stringify(body)})});
  return {db,env,jwt,worker,req,csrf:await csrfToken(env,{issuer:env.ACCESS_ISSUER,subject:'synthetic-owner'},NOW)};
}

test('R1 console Access signature issuer audience time and membership fail closed',async t=>{
  const x=await setup(t);
  for(const claims of [{iss:'https://other.cloudflareaccess.com'},{aud:['other']},{exp:Math.floor(NOW/1000)},{nbf:Math.floor(NOW/1000)+1},{sub:'other'}]) {
    const r=await x.worker.fetch(x.req('/devices',{token:await x.jwt.token(claims)}),x.env);assert.equal(r.status,claims.sub?403:401);
  }
  assert.equal((await x.worker.fetch(x.req('/devices',{token:await x.jwt.token({}, {alg:'HS256'})}),x.env)).status,401);
  assert.equal((await x.worker.fetch(x.req('/devices',{token:x.jwt.jwt.slice(0,-10)+'aaaaaaaaaa'}),x.env)).status,401);
  x.db.sqlite.exec('UPDATE admin_memberships SET active=0');
  assert.equal((await x.worker.fetch(x.req('/devices'),x.env)).status,403);
});

test('R1 console rejects host bypass query strings missing JWT and CSRF origin',async t=>{
  const x=await setup(t),body={alias:'Synthetic Mac',csrf:x.csrf};
  assert.equal((await x.worker.fetch(x.req('/devices',{host:'preview.workers.dev'}),x.env)).status,403);
  assert.equal((await x.worker.fetch(x.req('/devices?x=1'),x.env)).status,403);
  assert.equal((await x.worker.fetch(x.req('/devices',{token:''}),x.env)).status,401);
  for(const options of [{origin:'https://evil.invalid',body},{body:{alias:'Synthetic Mac'}},{body:{...body,csrf:'0'.repeat(75)}}])assert.equal((await x.worker.fetch(x.req('/admin/v1/enrollments',{method:'POST',...options}),x.env)).status,403);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM enrollments').get().n,0);
});

test('R1 console checks current membership inside mutation transaction',async t=>{
  const x=await setup(t);x.db.beforeBatch=async()=>x.db.sqlite.exec('UPDATE admin_memberships SET active=0');
  assert.equal((await x.worker.fetch(x.req('/admin/v1/enrollments',{method:'POST',body:{alias:'Synthetic Mac',csrf:x.csrf}}),x.env)).status,403);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM enrollments').get().n,0);
});

test('R1 self console cannot reuse a read grant after its owner role is downgraded before commit',async t=>{
  const x=await setup(t);x.env.REALM_EPOCH='synthetic-console-realm';
  x.db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(x.env.REALM_EPOCH);
  x.db.sqlite.prepare(`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,
    administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
    VALUES('self','active','synthetic-consent','versions-only',?,?,'synthetic-admin','synthetic-window','synthetic-notify','synthetic-incident','synthetic-stop','synthetic-return','synthetic-backup',0,?,?)`).run(NOW-1,NOW+86400000,NOW,NOW);
  x.db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at)
    VALUES('self',?,?,'synthetic-owner','self','synthetic','installation',NULL,'fleet.read',1,?,?,?,?)`).run(crypto.randomUUID(),x.env.ACCESS_ISSUER,x.env.REALM_EPOCH,NOW-1,NOW+86400000,NOW);
  x.db.beforeBatch=()=>x.db.sqlite.prepare("UPDATE admin_memberships SET role='auditor' WHERE tenant_id='self'").run();
  const response=await x.worker.fetch(x.req('/admin/v1/enrollments',{method:'POST',body:{alias:'Synthetic Mac',csrf:x.csrf}}),x.env);
  assert.equal(response.status,403);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM enrollments').get().n,0);
});

test('R1 console no-store CSP escaping and four screen boundaries',async t=>{
  const x=await setup(t),id=crypto.randomUUID();
  x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,'self','synthetic',?,'pending',?)").run(id,'<img src=x onerror=alert(1)>',NOW);
  for(const path of ['/','/enrollments','/devices','/devices/'+id,'/audit']){
    const r=await x.worker.fetch(x.req(path),x.env);assert.equal(r.status,200,path);assert.equal(r.headers.get('cache-control'),'no-store');assert.match(r.headers.get('content-security-policy'),/frame-ancestors 'none'/);
    const html=await r.text();assert.match(html,/<html lang="ja">/);assert.match(html,/aria-live="polite"/);assert.ok(!html.includes('<img src=x'));if(path.includes('devices')||path==='/')assert.match(html,/&lt;img/);
  }
  assert.equal((await x.worker.fetch(x.req('/devices/'+crypto.randomUUID()),x.env)).status,403);
  assert.equal((await x.worker.fetch(x.req('/admin/v1/enrollments'),x.env)).status,400);
  assert.equal((await x.worker.fetch(x.req('/admin/v1/commands',{method:'POST',body:{csrf:x.csrf}}),x.env)).status,400);
});

test('R1 console separates registration communication observation and loaded version',()=>{
  assert.equal(freshness(null,NOW),'never_seen');assert.equal(freshness(NOW-900000,NOW),'online');assert.equal(freshness(NOW-900001,NOW),'stale');assert.equal(freshness(NOW-86400001,NOW),'offline');
  const v=deviceView({device_id:crypto.randomUUID(),alias:'Synthetic',state:'revoked',last_contact_at:NOW,last_observed_at:null,snapshot:null},NOW);
  assert.equal(v.registration,'revoked');assert.equal(v.communication,'online');assert.equal(v.process,'unknown');assert.equal(v.loaded_commit,null);assert.equal(v.observation,'unknown');
});

test('R1 public health reveals no DB version or tenant data',async t=>{
  const x=await setup(t);const r=await x.worker.fetch(x.req('/health',{token:''}),{});
  assert.equal(r.status,403);
  const ok=await x.worker.fetch(x.req('/health',{token:''}),{CONSOLE_HOST:'console.invalid'});assert.equal(ok.status,200);assert.deepEqual(Object.keys(await ok.json()).sort(),['code','request_id']);
});

test('R1 console unavailable Access key service returns fixed 503 without exception text',async t=>{
  const x=await setup(t),worker=createConsole(()=>NOW,async()=>{throw new Error('SYNTHETIC_PRIVATE_EXCEPTION');});
  const r=await worker.fetch(x.req('/devices'),x.env);assert.equal(r.status,503);assert.equal((await r.json()).code,'ACCESS_UNAVAILABLE');
});

test('R1 console shows every axis in JST on one overview screen',async t=>{
  const x=await setup(t),id=crypto.randomUUID();
  x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at,last_contact_at,highest_sequence,snapshot) VALUES('self',?,'self','synthetic','合成Mac','pending',?,?,7,?)").run(id,NOW,NOW,JSON.stringify({connector_version:'0.1.0',installed:{mcs_commit:null,python_version:'3.14.8',macos_version:'26.5'},runtime:{mode:'hermes',mcs_process:'running',loaded_commit:null},dropped_events:0}));
  const html=await (await x.worker.fetch(x.req('/'),x.env)).text();
  for(const text of ['概要','システムの状態','受付量と上限','最近の監査','合成Mac','3.14.8','26.5','稼働中（running）','オンライン（15分以内）（online）',jst(NOW)])assert.ok(html.includes(text),text);
  assert.match(jst(Date.UTC(2026,9,22,15,0,0)),/^2026\/10\/23 00:00:00 JST$/);
  assert.equal(jst(null),'未取得');
});

test('R1 overview flags stopped or unknown MCS despite healthy recent communication',async t=>{
  const x=await setup(t),id=crypto.randomUUID();
  x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at,last_contact_at,last_observed_at,last_clock_status,observation_status,snapshot) VALUES('self',?,'self','synthetic','合成Mac','active',?,?,?,'ok','normal',?)").run(id,NOW,NOW,NOW,JSON.stringify({runtime:{mcs_process:'running'}}));
  const overview=async()=>await (await x.worker.fetch(x.req('/'),x.env)).text();
  assert.match(await overview(),/要確認の端末<\/dt><dd>なし<\/dd>/);
  for(const process of ['stopped','unknown']) {
    x.db.sqlite.prepare('UPDATE devices SET snapshot=? WHERE device_id=?').run(JSON.stringify({runtime:{mcs_process:process}}),id);
    assert.match(await overview(),/要確認の端末<\/dt><dd>合成Mac<\/dd>/,process);
  }
});

test('R1 console escapes stored enrollment fingerprints and sends browser hardening headers',async t=>{
  const x=await setup(t);
  x.db.sqlite.prepare("INSERT INTO enrollments(tenant_id,enrollment_id,installation_id,environment,alias,token_hash,issued_at,token_expires_at,state,fingerprint,consent_revision) VALUES('self',?,'self','synthetic','Synthetic Mac','synthetic-token-hash',?,?,'claimed','<b>\"x\"</b>synthetic','synthetic-consent')").run(crypto.randomUUID(),NOW,NOW+900000);
  const r=await x.worker.fetch(x.req('/enrollments'),x.env);assert.equal(r.status,200);const html=await r.text();
  assert.ok(html.includes('&lt;b&gt;&quot;x&quot;&lt;/b&gt;'),'fingerprint must be HTML-escaped');assert.ok(!html.includes('<b>"x"</b>'));
  assert.equal(r.headers.get('strict-transport-security'),'max-age=31536000');
  assert.equal(r.headers.get('cross-origin-opener-policy'),'same-origin');
  assert.equal(r.headers.get('cross-origin-resource-policy'),'same-origin');
  assert.ok(r.headers.get('permissions-policy').includes('camera=()'));
});
