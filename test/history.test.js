import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetHeartbeat, fleetRequest, accessFixture } from './support.js';
import { createIngest } from '../fleet/ingest.js';
import { createConsole } from '../fleet/console.js';
import { csrfToken } from '../fleet/access.js';
import { FleetRepository } from '../fleet/repository.js';
import { historyView, ONLINE_MS } from '../fleet/history.js';
import { timeStrip } from '../fleet/console-ui.js';

const MIN=60000,HOUR=3600000;
async function setup(t) {
  const db=fleetDatabase();t.after(()=>db.close());const env=fleetEnv(db);let now=NOW;db.clock=()=>now;
  const ingest=createIngest(()=>now),jwt=await accessFixture(env),console=createConsole(()=>now,jwt.fetcher);
  const admin=async(path,body)=>console.fetch(new Request('https://console.invalid'+path,{method:'POST',headers:{'content-type':'application/json','cf-access-jwt-assertion':jwt.jwt,origin:'https://console.invalid'},body:JSON.stringify({...body,csrf:await csrfToken(env,{issuer:env.ACCESS_ISSUER,subject:'synthetic-owner'},now)})}),env);
  const send=async(path,body,identity)=>ingest.fetch(await fleetRequest(path,body,identity,{now}),env);
  const issued=await(await admin('/admin/v1/enrollments',{alias:'Synthetic Mac'})).json();
  const identity=await(await send('/v2/enrollments/claim',{token:issued.token,key:KEY,claim_id:crypto.randomUUID(),connector_version:'0.1.0'})).json();
  const row=db.sqlite.prepare('SELECT * FROM enrollments WHERE enrollment_id=?').get(issued.enrollment_id);
  assert.equal((await admin('/admin/v1/enrollments/approve',{enrollment_id:issued.enrollment_id,fingerprint:row.fingerprint.slice(0,16)})).status,200);
  assert.equal((await send('/v2/enrollments/confirm',{claim_id:identity.claim_id,consent_revision:'sdc-self-monitoring-v1'},identity)).status,200);
  let sequence=0;
  const beat=async(runtime={})=>{const body=fleetHeartbeat({sequence:++sequence,observed_at:new Date(now).toISOString().replace('.000Z','Z')});body.runtime={...body.runtime,...runtime};
    const r=await send('/v2/heartbeats',body,identity);assert.equal(r.status,200,JSON.stringify(await r.clone().json()));return body;};
  const gaps=()=>db.sqlite.prepare('SELECT started_at,ended_at FROM contact_gaps ORDER BY started_at').all().map(g=>({...g}));
  const view=async path=>console.fetch(new Request('https://console.invalid'+path,{headers:{'cf-access-jwt-assertion':await jwt.token({exp:Math.floor(now/1000)+3600,nbf:Math.floor(now/1000)-1})}}),env);
  return {db,env,identity,send,beat,gaps,view,advance:ms=>{now+=ms;},time:()=>now};
}

test('HISTORY a heartbeat after more than the online window records one gap from the previous receipt to this one',async t=>{
  const x=await setup(t);
  await x.beat();x.advance(10*MIN);await x.beat();assert.deepEqual(x.gaps(),[],'receipts inside the online window leave no gap');
  const last=x.time();x.advance(ONLINE_MS);await x.beat();assert.deepEqual(x.gaps(),[],'exactly the window is still online');
  const from=x.time();x.advance(3*HOUR);const body=await x.beat({mcs_process:'stopped'});
  assert.deepEqual(x.gaps(),[{started_at:from,ended_at:x.time()}]);assert.ok(from>last);
  // A replay of the same event is a duplicate, not a new receipt.
  const replay=await x.send('/v2/heartbeats',body,x.identity);assert.equal(replay.status,200);assert.equal(x.gaps().length,1);
  x.advance(5*MIN);await x.beat();assert.equal(x.gaps().length,1);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM heartbeat_transitions').get().n,3,'first report, stopped, running again');
});

test('HISTORY view merges gaps with reported state changes, adds the ongoing gap and never reads another device',async t=>{
  const x=await setup(t),device=x.identity.device_id,repo=new FleetRepository(x.db,x.time);
  await x.beat();x.advance(2*HOUR);await x.beat({mcs_process:'stopped'});x.advance(5*MIN);await x.beat();x.advance(40*MIN);
  const row=await repo.device('self',device),h=await historyView({tenant:'self'},repo,device,row,x.time());
  assert.deepEqual(h.events.map(e=>e.kind+(e.open?':open':'')+(e.first?':first':'')),['gap:open','change','gap','change','change:first']);
  assert.deepEqual(h.events[1].changes.map(c=>[c.field,c.from,c.to]),[['mcs_process','stopped','running']]);
  assert.deepEqual(h.events[3].changes.map(c=>[c.field,c.from,c.to]),[['mcs_process','running','stopped']]);
  assert.equal(h.gapCount,2);assert.equal(h.downMs,2*HOUR+40*MIN);assert.equal(h.longestMs,2*HOUR);assert.ok(h.availability>0&&h.availability<1);
  const other=await historyView({tenant:'self'},repo,crypto.randomUUID(),row,x.time());assert.equal(other.events.filter(e=>!e.open).length,0);
  // A suspended device has no ongoing gap: nothing is expected from it.
  assert.equal((await historyView({tenant:'self'},repo,device,{...row,state:'suspended'},x.time())).gapCount,1);
});

test('HISTORY page shows the strip, totals and events under the Console CSP and records the view',async t=>{
  const x=await setup(t),device=x.identity.device_id;
  await x.beat();x.advance(26*HOUR);await x.beat({mcs_process:'stopped'});x.advance(5*MIN);await x.beat();
  const before=x.db.sqlite.prepare("SELECT COUNT(*) n FROM audit_events WHERE action='CONSOLE_VIEWED'").get().n;
  const r=await x.view(`/devices/${device}/history`);assert.equal(r.status,200);const html=await r.text();
  for(const text of ['端末の履歴','接続率（1日）','途切れの合計','1日2時間','プロセス: 稼働中 → 停止中','プロセス: 停止中 → 稼働中','class="chart strip"','aria-current="page">履歴'])assert.ok(html.includes(text),text);
  assert.match(html,/<rect class="mark-critical"/,'a gap over a day is marked as serious');assert.doesNotMatch(html,/style="|<img|data:/);
  assert.ok(r.headers.get('content-security-policy').includes("default-src 'none'"));assert.equal(r.headers.get('cache-control'),'no-store');
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM audit_events WHERE action='CONSOLE_VIEWED'").get().n,before+1);
  assert.equal((await x.view(`/devices/${crypto.randomUUID()}/history`)).status,403);
  assert.ok((await(await x.view(`/devices/${device}`)).text()).includes(`href="/devices/${device}/history"`));
});

test('HISTORY time strip keeps short spans visible, clamps to its range and escapes labels',()=>{
  const evil='<script>alert(1)</script>';
  const strip=timeStrip({key:'t',title:evil,from:0,to:1000,spans:[{from:-50,to:1,tone:'warning',label:evil},{from:999,to:2000,tone:'bogus',label:'b'}],ticks:[{at:500,label:evil}]});
  assert.ok(!strip.includes('<script>'));assert.match(strip,/<rect class="mark-warning" x="0\.0" y="0" width="3\.0"/);assert.match(strip,/<rect class="mark-neutral" x="597\.0"/);
  assert.match(timeStrip({key:'t',title:'t',from:5,to:5,spans:[]}),/class="empty"/);
});

test('HISTORY totals count every stored gap past the 200-row listing, and the period follows retention',async t=>{
  const x=await setup(t),device=x.identity.device_id,repo=new FleetRepository(x.db,x.time);
  await x.beat();x.advance(29*24*HOUR);await x.beat();x.db.sqlite.exec('DELETE FROM contact_gaps');
  // 2時間おきに1時間の途切れを300件。表の上限（200件）を超える。
  const insert=x.db.sqlite.prepare('INSERT INTO contact_gaps VALUES(?,?,?,?,?)'),end=x.time()-HOUR;
  for(let i=0;i<300;i++)insert.run('self',device,crypto.randomUUID(),end-i*2*HOUR-HOUR,end-i*2*HOUR);
  const row=await repo.device('self',device),h=await historyView({tenant:'self'},repo,device,row,x.time());
  assert.ok(h.truncated);assert.equal(h.gaps.length,200);assert.equal(h.gapCount,300);assert.equal(h.downMs,300*HOUR);assert.equal(h.longestMs,HOUR);
  assert.ok(Math.abs(h.availability-(1-300*HOUR/(x.time()-h.from)))<1e-9);
  // 保持が7日の契約では、7日より前の途切れが消えているので、集計も7日に揃える。
  x.db.sqlite.prepare("INSERT INTO tenant_contracts(tenant_id,heartbeat_days,created_at,updated_at) VALUES('self',7,?,?)").run(x.time(),x.time());
  const week=await historyView({tenant:'self'},repo,device,row,x.time());
  assert.equal(week.from,x.time()-7*24*HOUR);assert.equal(week.gapCount,84);
});

test('HISTORY shows no connection rate for a device that has never reported',async t=>{
  const x=await setup(t),device=x.identity.device_id,repo=new FleetRepository(x.db,x.time);
  x.db.sqlite.prepare('UPDATE devices SET last_contact_at=NULL WHERE device_id=?').run(device);
  const row=await repo.device('self',device);
  const h=await historyView({tenant:'self'},repo,device,row,x.time());assert.equal(h.availability,null);assert.equal(h.gapCount,0);
  const html=await(await x.view(`/devices/${device}/history`)).text();assert.match(html,/接続率（1時間）/);assert.match(html,/接続率（1時間）[\s\S]{0,400}未接続/);
});
