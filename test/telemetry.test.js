import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetRequest, accessFixture } from './support.js';
import { createIngest } from '../fleet/ingest.js';
import { createConsole } from '../fleet/console.js';
import { encryptKey, scope } from '../fleet/crypto.js';
import { FleetRepository } from '../fleet/repository.js';
import { runRetention } from '../fleet/retention.js';
import { digest } from '../src/security.js';

const hw={schema_version:'sdc.telemetry.hardware.v1',chip:'Apple M4',model:'Mac16,1',memory_bytes:17179869184,os_name:'macOS',os_version:'15.1'};
const ops={schema_version:'sdc.telemetry.operations.v1',uptime_seconds:3600,boot_id:'boot-synthetic-1',services:[{name:'mcs',state:'running'},{name:'hermes',state:'stopped'}]};
const logs=(extra={})=>({schema_version:'sdc.telemetry.logs.v1',window_seconds:3600,entries:[{at:NOW-60000,level:'info',source:'collector',message:'synthetic cycle complete'}],dropped:0,...extra});
const mcs=(extra={})=>({schema_version:'sdc.telemetry.mcs.v1',health_overall:'degraded',run_status:'partial',state_reasons:['extract_backlog','notify_unknown'],backup_state:'ok',last_ok_age_seconds:120,...extra});
const errors={schema_version:'sdc.telemetry.errors.v1',window_seconds:3600,total:2,by_source:[{source:'extract_loop_error',count:2}],truncated:0};
const performance={schema_version:'sdc.telemetry.performance.v1',disk_free_mb:8192,ledger_bytes:1048576,ledger_wal_bytes:2048};
const jobs={schema_version:'sdc.telemetry.jobs.v1',semantic_pending:3,semantic_oldest_age_seconds:90,notification_unsettled_attempts:2};
const release={schema_version:'sdc.telemetry.release.v1',runtime_mode:'standalone',installed_commit:'a1b2c3',python_version:'3.13.7',macos_version:'15.3'};
const host={schema_version:'sdc.telemetry.host.v1',cpu_count:10,load1:1.5,load5:2.25,load15:3,mem_total_bytes:17179869184,mem_free_pct:42,swap_used_mb:128.5,swap_total_mb:2048};
const llm={schema_version:'sdc.telemetry.llm.v1',health:'ok',slots_total:2,slots_busy:1};
const extraction={schema_version:'sdc.telemetry.extraction.v1',current:850,eligible:1000,poison_gated:12};
const report=(extra={})=>({schema_version:'sdc.device-telemetry.v1',report_id:crypto.randomUUID(),sequence:1,observed_at:NOW,sections:{hardware:hw,operations:ops,host,logs:logs(),mcs:mcs(),llm,errors,performance,jobs,extraction,release},...extra});

async function setup(t,envExtra={}) {
  const db=fleetDatabase();t.after(()=>db.close());const env={...fleetEnv(db),...envExtra};
  const identity={device_id:crypto.randomUUID(),key_id:crypto.randomUUID()};
  db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,'self','synthetic','Synthetic','active',?)").run(identity.device_id,NOW);
  db.sqlite.prepare("INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at) VALUES('self',?,?,1,'active',?,'synthetic-1',?,?)").run(identity.device_id,identity.key_id,await encryptKey(env,scope(env),identity.device_id,identity.key_id,KEY),await digest(KEY),NOW);
  const ingest=createIngest(()=>NOW),jwt=await accessFixture(env),console=createConsole(()=>NOW,jwt.fetcher);
  const send=async(b,options={})=>ingest.fetch(await fleetRequest('/v2/device/telemetry',b,identity,options),env);
  return {db,env,identity,send,ingest,console,jwt};
}

test('telemetry endpoint is enabled by default and explicit false disables it',async t=>{
  const enabled=await setup(t);
  assert.equal((await enabled.send(report())).status,200);
  const x=await setup(t,{TELEMETRY_ENABLED:'false'});
  assert.equal((await x.send(report())).status,403);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM device_telemetry_reports').get().n,0);
});

test('accepts a bounded report and stores only allowlisted section fields',async t=>{
  const x=await setup(t),b=report();
  const r=await x.send(b);assert.equal(r.status,200,JSON.stringify(await r.clone().json()));
  const j=await r.json();assert.equal(j.code,'accepted');assert.deepEqual(j.sections.sort(),['errors','extraction','hardware','host','jobs','llm','logs','mcs','operations','performance','release']);
  const row=x.db.sqlite.prepare('SELECT * FROM device_telemetry_reports').get();
  assert.equal(row.report_id,b.report_id);assert.equal(row.sequence,1);assert.equal(row.observed_at,NOW);
  const stored=JSON.parse(row.sections);
  assert.equal(stored.hardware.chip,'Apple M4');assert.equal(stored.operations.services.length,2);
  assert.equal(stored.logs.entries.length,1);
  assert.equal(stored.mcs.health_overall,'degraded');assert.deepEqual(stored.mcs.state_reasons,['extract_backlog','notify_unknown']);
  assert.equal(stored.errors.total,2);assert.equal(stored.performance.disk_free_mb,8192);assert.equal(stored.jobs.semantic_pending,3);assert.equal(stored.release.installed_commit,'a1b2c3');
  assert.equal(stored.host.mem_free_pct,42);assert.equal(stored.llm.health,'ok');assert.equal(stored.extraction.current,850);
});

test('accepted report stores normalized fixed metrics without free text',async t=>{
  const x=await setup(t),b=report();
  assert.equal((await x.send(b)).status,200);
  const m=x.db.sqlite.prepare('SELECT * FROM device_telemetry_metrics').get();
  assert.equal(m.report_id,b.report_id);assert.equal(m.sequence,1);assert.equal(m.observed_at,NOW);
  assert.equal(m.errors_total,2);assert.equal(m.disk_free_mb,8192);assert.equal(m.semantic_pending,3);
  assert.equal(m.installed_commit,'a1b2c3');assert.equal(m.health_overall,'degraded');assert.equal(m.run_status,'partial');
  assert.deepEqual(JSON.parse(m.error_sources),[{source:'extract_loop_error',count:2}]);
  assert.ok(!('message' in m),'log free text is not copied into the analytics fact table');
});

test('duplicate replay does not replace the latest activity marker',async t=>{
  const x=await setup(t),first=report(),second=report();
  assert.equal((await x.send(first)).status,200);
  assert.equal((await x.send(second)).status,200);
  assert.equal((await x.send(first)).status,200);
  const a=x.db.sqlite.prepare('SELECT * FROM device_telemetry_activity').get();
  assert.equal(a.last_report_id,second.report_id,'保存済みreportの再送で新規reportの位置を巻き戻さない');
});

test('identical replay is a duplicate and a changed body under the same id conflicts',async t=>{
  const x=await setup(t),b=report();
  assert.equal((await x.send(b)).status,200);
  const again=await x.send(b);assert.equal(again.status,200);assert.equal((await again.json()).code,'duplicate');
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM device_telemetry_reports').get().n,1);
  assert.equal((await x.send(report({report_id:b.report_id,sequence:2}))).status,409);
});

test('rejects unknown fields, unknown sections, PII messages and out-of-range values',async t=>{
  const x=await setup(t),b=report();
  const bad=[
    {...b,extra:1},
    {...b,sections:{...b.sections,mystery:{schema_version:'sdc.telemetry.x.v1'}}},
    {...b,sections:{hardware:{schema_version:'sdc.telemetry.hardware.v9',chip:'x'}}},
    {...b,sections:{hardware:{schema_version:'sdc.telemetry.hardware.v1'}}},
    {...b,sections:{logs:logs({entries:[{at:NOW,level:'info',source:'collector',message:'mail me at a@b.co'}]})}},
    {...b,sections:{logs:logs({entries:[{at:NOW,level:'info',source:'collector',message:'file /Users/synthetic/secret.txt'}]})}},
    {...b,sections:{logs:logs({entries:[{at:NOW,level:'verbose',source:'collector'}]})}},
    {...b,sections:{logs:logs({entries:[{at:NOW+600000,level:'info',source:'collector'}]})}},
    {...b,sections:{logs:logs({entries:Array(51).fill({at:NOW,level:'info',source:'collector'})})}},
    {...b,sections:{operations:{schema_version:'sdc.telemetry.operations.v1',services:[{name:'MCS!',state:'running'}]}}},
    {...b,sections:{mcs:mcs({health_overall:'healthy'})}},
    {...b,sections:{mcs:mcs({state_reasons:['patient name']})}},
    {...b,sections:{mcs:{schema_version:'sdc.telemetry.mcs.v1'}}},
    {...b,sections:{errors:{...errors,total:1}}},
    {...b,sections:{errors:{...errors,by_source:[{source:'bad source',count:1}]}}},
    {...b,sections:{performance:{schema_version:'sdc.telemetry.performance.v1'}}},
    {...b,sections:{jobs:{...jobs,semantic_pending:-1}}},
    {...b,sections:{release:{...release,runtime_mode:'linux'}}},
    {...b,sections:{host:{...host,load1:-1}}},
    {...b,sections:{host:{...host,load1:NaN}}},
    {...b,sections:{host:{...host,swap_used_mb:Infinity}}},
    {...b,sections:{host:{...host,mem_free_pct:101}}},
    {...b,sections:{host:{...host,cpu_count:0}}},
    {...b,sections:{host:{...host,mystery:1}}},
    {...b,sections:{host:{schema_version:'sdc.telemetry.host.v1'}}},
    {...b,sections:{llm:{...llm,slots_busy:3}}},
    {...b,sections:{llm:{...llm,health:'Loading Model'}}},
    {...b,sections:{llm:{...llm,down_for_seconds:-5}}},
    {...b,sections:{llm:{schema_version:'sdc.telemetry.llm.v1'}}},
    {...b,sections:{extraction:{...extraction,current:-1}}},
    {...b,sections:{extraction:{...extraction,note:'synthetic free text'}}},
    {...b,sections:{extraction:{schema_version:'sdc.telemetry.extraction.v1'}}},
    {...b,sections:{logs:logs({entries:[{at:NOW,level:'info',source:'/etc/passwd'}]})}},
    {...b,observed_at:NOW+600000},
    {...b,sequence:0},
    {...b,sections:{}},
    {...b,sections:{constructor:{free_text:'synthetic'}}},
    {...b,sections:{toString:{schema_version:'sdc.telemetry.hardware.v1',chip:'x'}}},
    {...b,sections:{valueOf:{schema_version:'sdc.telemetry.hardware.v1',chip:'x'}}},
    {...b,sections:{hasOwnProperty:{schema_version:'sdc.telemetry.hardware.v1',chip:'x'}}},
    {...b,sections:{hardware:hw,constructor:{free_text:'synthetic'}}},
    {...b,sections:{hardware:{...hw,chip:'owner a@b.co'}}},
    {...b,sections:{hardware:{...hw,os_name:'macOS\nsecond line'}}},
    {...b,sections:{hardware:{...hw,os_version:'15.1 /Volumes/Synthetic/x'}}},
    {...b,sections:{logs:logs({entries:[{at:NOW,level:'info',source:'collector',message:'see https://example.invalid/x'}]})}},
    {...b,sections:{logs:logs({entries:[{at:NOW,level:'info',source:'collector',message:'wrote /private/var/synthetic.db'}]})}},
    {...b,sections:{logs:logs({entries:[{at:NOW,level:'info',source:'collector',message:'copied C:\\Synthetic\\x'}]})}},
    {...b,sections:{logs:logs({entries:[{at:NOW,level:'info',source:'collector',message:'nic 00:1B:44:11:3A:B7 up'}]})}},
  ];
  for(const body of bad)assert.equal((await x.send(body)).status,400,JSON.stringify(body).slice(0,140));
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM device_telemetry_reports').get().n,0);
});

test('per-device daily telemetry budget is enforced inside admission',async t=>{
  const x=await setup(t);
  x.db.sqlite.prepare("INSERT INTO admission_usage(tenant_id,resource,bucket,count) VALUES('self','telemetry:'||?,date(?/1000,'unixepoch'),288)").run(x.identity.device_id,NOW);
  assert.equal((await x.send(report())).status,409);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM device_telemetry_reports').get().n,0);
});

test('replays do not spend the new-report budget but are capped as requests',async t=>{
  const x=await setup(t),b=report(),day="date(?/1000,'unixepoch')";
  const usage=resource=>x.db.sqlite.prepare(`SELECT count FROM admission_usage WHERE tenant_id='self' AND resource=?||? AND bucket=${day}`).get(resource,x.identity.device_id,NOW)?.count??0;
  const commits=()=>x.db.sqlite.prepare('SELECT COUNT(*) n FROM request_commits').get().n;
  assert.equal((await x.send(b)).status,200);
  for(let i=0;i<3;i++)assert.equal((await(await x.send(b)).json()).code,'duplicate');
  assert.equal(usage('telemetry:'),1,'only the stored report spends the new-report budget');
  assert.equal(usage('telemetry-request:'),4,'every admitted request is counted');
  x.db.sqlite.prepare(`UPDATE admission_usage SET count=288 WHERE tenant_id='self' AND resource='telemetry:'||?`).run(x.identity.device_id);
  assert.equal((await(await x.send(b)).json()).code,'duplicate','a stored report can still be acknowledged at the new-report cap');
  assert.equal((await x.send(report())).status,409);
  x.db.sqlite.prepare(`UPDATE admission_usage SET count=1152 WHERE tenant_id='self' AND resource='telemetry-request:'||?`).run(x.identity.device_id);
  const before=commits();
  for(let i=0;i<3;i++)assert.equal((await x.send(b)).status,409,'replays past the request cap are refused');
  assert.equal(commits(),before,'refused replays write nothing');
  assert.equal(usage('telemetry-request:'),1152);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM device_telemetry_reports').get().n,1);
});

test('reports older than the retention window are purged on receive',async t=>{
  const x=await setup(t),old=crypto.randomUUID();
  x.db.sqlite.prepare("INSERT INTO device_telemetry_reports(tenant_id,device_id,report_id,sequence,observed_at,received_at,body_hash,sections) VALUES('self',?,?,1,?,?,?,'{}')").run(x.identity.device_id,old,NOW-8*86400000,NOW-8*86400000,'0'.repeat(64));
  assert.equal((await x.send(report())).status,200);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM device_telemetry_reports WHERE report_id=?').get(old).n,0);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM device_telemetry_reports').get().n,1);
});

test('retention deletes expired telemetry even after sending stops',async t=>{
  const x=await setup(t),old=crypto.randomUUID(),recent=crypto.randomUUID();
  const insert=(id,at)=>x.db.sqlite.prepare("INSERT INTO device_telemetry_reports(tenant_id,device_id,report_id,sequence,observed_at,received_at,body_hash,sections) VALUES('self',?,?,1,?,?,?,'{}')").run(x.identity.device_id,id,at,at,'0'.repeat(64));
  insert(old,NOW-8*86400000);insert(recent,NOW-86400000);
  await runRetention(x.env,scope(x.env),new FleetRepository(x.db,()=>NOW));
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM device_telemetry_reports WHERE report_id=?').get(old).n,0);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM device_telemetry_reports WHERE report_id=?').get(recent).n,1);
});

test('normalized metrics survive raw report retention and expire after 90 days',async t=>{
  const x=await setup(t),old=crypto.randomUUID(),recent=crypto.randomUUID();
  const insert=(id,at)=>x.db.sqlite.prepare(`INSERT INTO device_telemetry_metrics(tenant_id,device_id,report_id,sequence,bucket_start,observed_at,received_at,errors_total)
    VALUES('self',?,?,1,?,?,?,1)`).run(x.identity.device_id,id,Math.floor(at/3600000)*3600000,at,at);
  insert(old,NOW-91*86400000);insert(recent,NOW-8*86400000);
  await runRetention(x.env,scope(x.env),new FleetRepository(x.db,()=>NOW));
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM device_telemetry_metrics WHERE report_id=?').get(old).n,0);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM device_telemetry_metrics WHERE report_id=?').get(recent).n,1,'raw telemetryは7日でも正規化factは90日まで残る');
});

test('telemetry requires device authentication',async t=>{
  const x=await setup(t);
  const r=await x.ingest.fetch(await fleetRequest('/v2/device/telemetry',report(),null),x.env);
  assert.equal(r.status,401);
});

test('console renders latest sections escaped and keeps an honest empty state',async t=>{
  const x=await setup(t);
  const evil=logs({entries:[{at:NOW-1000,level:'warning',source:'collector',message:'<img src=x onerror=alert(1)> synthetic'}]});
  assert.equal((await x.send(report({sections:{logs:evil}}))).status,200);
  const get=id=>x.console.fetch(new Request('https://console.invalid/devices/'+id+'/telemetry',{headers:{'cf-access-jwt-assertion':x.jwt.jwt}}),x.env);
  const page=await get(x.identity.device_id);assert.equal(page.status,200);
  const html=await page.text();
  assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'),'log message must be HTML-escaped');
  assert.ok(!html.includes('<img src=x onerror=alert(1)>'),'raw markup must not reach the page');
  assert.ok(html.includes('Apple M4')===false,'only sent sections are shown');
  const other={device_id:crypto.randomUUID(),key_id:crypto.randomUUID()};
  x.db.sqlite.prepare("INSERT INTO installations VALUES('self','inst-b','synthetic','Synthetic second')").run();
  x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,'inst-b','synthetic','Other','active',?)").run(other.device_id,NOW);
  x.db.sqlite.prepare("INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at) VALUES('self',?,?,1,'active',?,'synthetic-1',?,?)").run(other.device_id,other.key_id,await encryptKey(x.env,scope(x.env),other.device_id,other.key_id,KEY),await digest(KEY),NOW);
  const empty=await get(other.device_id);assert.equal(empty.status,200);
  assert.ok((await empty.text()).includes('未受信'),'other device must not see this telemetry');
});

test('overview chooses the same latest report as device detail when receive times tie',async t=>{
  const x=await setup(t);
  const lowCommit='1'.repeat(40),highCommit='2'.repeat(40);
  const low=report({report_id:'11111111-1111-4111-8111-111111111111',sequence:1,sections:{release:{...release,installed_commit:lowCommit}}});
  const high=report({report_id:'ffffffff-ffff-4fff-8fff-ffffffffffff',sequence:2,sections:{release:{...release,installed_commit:highCommit}}});
  assert.equal((await x.send(low)).status,200);assert.equal((await x.send(high)).status,200);
  const detail=await(await x.console.fetch(new Request('https://console.invalid/devices/'+x.identity.device_id+'/telemetry',{headers:{'cf-access-jwt-assertion':x.jwt.jwt}}),x.env)).text();
  const overview=await(await x.console.fetch(new Request('https://console.invalid/',{headers:{'cf-access-jwt-assertion':x.jwt.jwt}}),x.env)).text();
  assert.ok(detail.includes(highCommit));assert.ok(!detail.includes(lowCommit));
  assert.ok(overview.includes(highCommit.slice(0,12)));assert.ok(!overview.includes(lowCommit.slice(0,12)),'overview must use the detail page tie-break order');
});

test('overview aggregates only the latest telemetry report per device',async t=>{
  const x=await setup(t);
  assert.equal((await x.send(report())).status,200);
  const page=await x.console.fetch(new Request('https://console.invalid/',{headers:{'cf-access-jwt-assertion':x.jwt.jwt}}),x.env);
  assert.equal(page.status,200);
  const html=await page.text();
  assert.ok(html.includes('テレメトリ集計'));
  assert.ok(html.includes('error/critical負荷指標'));
  assert.ok(html.includes('配備版の分布'));
  assert.ok(html.includes('telemetryで注意が必要な端末'));
  assert.ok(html.includes('Synthetic'));
  assert.ok(html.includes('a1b2c3'));
});

test('console renders host, llm and extraction panels from the latest report',async t=>{
  const x=await setup(t);
  assert.equal((await x.send(report({sections:{host,llm,extraction}}))).status,200);
  const page=await x.console.fetch(new Request('https://console.invalid/devices/'+x.identity.device_id+'/telemetry',{headers:{'cf-access-jwt-assertion':x.jwt.jwt}}),x.env);
  assert.equal(page.status,200);
  const html=await page.text();
  assert.ok(html.includes('ホスト資源'));
  assert.ok(html.includes('load平均（1分）'));
  assert.ok(html.includes('42%'),'mem_free_pct must render as a percentage');
  assert.ok(html.includes('ローカルLLM'));
  assert.ok(html.includes('slot使用中'));
  assert.ok(html.includes('抽出世代カバレッジ'));
  assert.ok(html.includes('85%'),'derived coverage ratio must render');
  assert.ok(html.includes('poison gateで保留'));
});

test('console organizes telemetry into operational groups with explicit measurements',async t=>{
  const x=await setup(t);
  assert.equal((await x.send(report())).status,200);
  const page=await x.console.fetch(new Request('https://console.invalid/devices/'+x.identity.device_id+'/telemetry',{headers:{'cf-access-jwt-assertion':x.jwt.jwt}}),x.env);
  assert.equal(page.status,200);
  const html=await page.text();
  assert.ok(html.includes('最新レポートの整理'));
  assert.ok(html.includes('固定条件での確認事項'));
  assert.ok(html.includes('reportに含まれる項目'));
  assert.ok(html.includes('11/11'),'all fixed sections in the synthetic report are counted');
  assert.ok(html.includes('<h2 class="flow-heading">実行状態</h2>'));
  assert.ok(html.includes('<h2 class="flow-heading">リソース</h2>'));
  assert.ok(html.includes('<h2 class="flow-heading">処理状況</h2>'));
  const groupOrder=['<h2 class="flow-heading">実行状態</h2>','<h2 class="flow-heading">リソース</h2>','<h2 class="flow-heading">処理状況</h2>'].map(x=>html.indexOf(x));assert.ok(groupOrder[0]<groupOrder[1]&&groupOrder[1]<groupOrder[2],'group order is stable');
  assert.ok(html.includes('メモリ使用'));
  assert.ok(html.includes('slot使用'));
  assert.ok(html.includes('抽出カバレッジ'));
  assert.ok(html.includes('空き 8192MB'),'the fixed low-disk threshold appears in the attention summary');
});

test('overview keeps devices without telemetry visible as unknown',async t=>{
  const x=await setup(t);
  assert.equal((await x.send(report())).status,200);
  const missing=crypto.randomUUID();
  x.db.sqlite.prepare("INSERT INTO installations VALUES('self','inst-missing','synthetic','Missing installation')").run();
  x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,'inst-missing','synthetic','Missing telemetry','active',?)").run(missing,NOW);
  const page=await x.console.fetch(new Request('https://console.invalid/',{headers:{'cf-access-jwt-assertion':x.jwt.jwt}}),x.env);
  assert.equal(page.status,200);
  const html=await page.text();
  assert.ok(html.includes('有効端末のtelemetry状態（最新report）'));
  assert.ok(html.includes('不明または未受信'));
  assert.ok(html.includes('Missing telemetry'),'a reporting-less active device is not omitted from fleet telemetry');
  assert.ok(html.includes('telemetry未受信'));
  assert.ok(html.includes('>MCS<')&&html.includes('>LLM<'),'fleet table separates MCS and local LLM health');
});

test('overview shows sections missing from a report as unknown, not healthy',async t=>{
  const x=await setup(t);
  assert.equal((await x.send(report({sections:{host,mcs:mcs({health_overall:'ok'}),llm}}))).status,200);
  const page=await x.console.fetch(new Request('https://console.invalid/',{headers:{'cf-access-jwt-assertion':x.jwt.jwt}}),x.env);
  assert.equal(page.status,200);
  const html=await page.text();
  assert.ok(html.includes('error: 未取得、容量: 未取得、queue: 未取得、MCS: ok、LLM: ok'));
  assert.ok(!html.includes('error: 0件'));
});

test('host, llm and extraction sections are stored raw but not normalized into metrics',async t=>{
  const x=await setup(t);
  assert.equal((await x.send(report({sections:{host,llm,extraction}}))).status,200);
  const raw=x.db.sqlite.prepare('SELECT sections FROM device_telemetry_reports').get();
  const stored=JSON.parse(raw.sections);
  assert.equal(stored.host.mem_free_pct,42);
  assert.equal(stored.llm.slots_busy,1);
  assert.equal(stored.extraction.poison_gated,12);
  const metrics=x.db.sqlite.prepare('SELECT * FROM device_telemetry_metrics').all();
  assert.equal(metrics.length,1,'metric row exists for the fixed counters');
  const columns=Object.keys(metrics[0]);
  const newFields=['cpu_count','load1','load5','load15','mem_total_bytes','mem_free_pct','swap_used_mb','swap_total_mb','slots_total','slots_busy','down_for_seconds','current','eligible','poison_gated','health'];
  for(const c of columns)assert.ok(!newFields.includes(c),'no new-section column in metrics: '+c);
});

test('a report older than 26 hours is critical in both the fleet summary and the device detail',async t=>{
  const x=await setup(t);
  assert.equal((await x.send(report({sections:{host,llm}}))).status,200);
  x.db.sqlite.prepare('UPDATE device_telemetry_reports SET received_at=?').run(NOW-27*3600000);
  const html=async path=>(await x.console.fetch(new Request('https://console.invalid'+path,{headers:{'cf-access-jwt-assertion':x.jwt.jwt}}),x.env)).text();
  assert.match(await html('/'),/tone-critical[^>]*>(?:(?!<\/tr>)[\s\S])*?\/telemetry">Synthetic/);
  const detail=await html('/devices/'+x.identity.device_id+'/telemetry'),at=detail.indexOf('26時間を超えています');
  assert.ok(at>0);assert.ok(detail.slice(detail.lastIndexOf('<li',at),at).includes('tone-critical'));
});

test('overview does not call a device normal when the run state failed, the queue age is missing or the report is late',async t=>{
  const overview=async (sections,ageMs=0)=>{
    const x=await setup(t);assert.equal((await x.send(report({sections}))).status,200);
    if(ageMs)x.db.sqlite.prepare('UPDATE device_telemetry_reports SET received_at=?').run(NOW-ageMs);
    return (await x.console.fetch(new Request('https://console.invalid/',{headers:{'cf-access-jwt-assertion':x.jwt.jwt}}),x.env)).text();
  };
  const run=await overview({mcs:mcs({health_overall:'ok',run_status:'failed'})});
  assert.ok(run.includes('MCS: ok / failed'));assert.ok(run.includes('MCS実行状態が failed です'));
  for(const partial of [{schema_version:jobs.schema_version,notification_unsettled_attempts:0},{schema_version:jobs.schema_version,semantic_pending:3},{schema_version:jobs.schema_version,semantic_pending:0}])assert.ok((await overview({jobs:partial})).includes('queue: 未取得'),JSON.stringify(partial));
  assert.ok((await overview({jobs:{schema_version:jobs.schema_version,semantic_pending:0,extract_qc_pending:0,notification_pending_cards:0}})).includes('queue: 滞留なし'));
  const none='条件を超えた端末はありません';
  assert.ok((await overview({host})).includes(none));
  const late=await overview({host},27*3600000);assert.ok(!late.includes(none));assert.ok(late.includes('最終受信から'));
});

test('a telemetry outage stays critical after the 7-day retention deletes the report body',async t=>{
  const x=await setup(t);assert.equal((await x.send(report({sections:{host,llm}}))).status,200);
  x.db.sqlite.exec('DELETE FROM device_telemetry_reports');
  x.db.sqlite.prepare('UPDATE device_telemetry_activity SET last_received_at=?').run(NOW-8*86400000);
  const html=async path=>(await x.console.fetch(new Request('https://console.invalid'+path,{headers:{'cf-access-jwt-assertion':x.jwt.jwt}}),x.env)).text();
  const overview=await html('/'),detail=await html('/devices/'+x.identity.device_id+'/telemetry');
  assert.ok(overview.includes('最終受信から'));assert.ok(!overview.includes('条件を超えた端末はありません'));assert.ok(!overview.includes('telemetry未受信'));
  assert.ok(detail.includes('レポート本文は残っていません'));assert.ok(!detail.includes('テレメトリは未受信です'));
});
