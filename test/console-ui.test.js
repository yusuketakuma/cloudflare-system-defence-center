import test from 'node:test';
import assert from 'node:assert/strict';
import { escapeHTML, shell, navigation, pill, panel, kpiRow, table, statusBar, meter, activityChart, stateBars, attentionList, featureFlags, facts, STYLES } from '../fleet/console-ui.js';

// Synthetic values only; the module never touches DB, env or network.
const evil='<script>alert(1)</script>"\'&';
const page=content=>shell({title:'概要',content,csrf:'1792663200.'+'a'.repeat(64),nonce:'synthetic-nonce',active:'overview',flags:{support:true,web:false},script:'void 0',updatedAt:'2026/10/24 15:00'});

test('Console UI shell keeps the existing page contract and CSP-safe output',()=>{
  const html=page(panel('端末',table({caption:'端末',columns:[{label:'別名'}],rows:[[evil]],empty:'なし'})));
  assert.match(html,/<html lang="ja">/);assert.match(html,/<meta name="csrf" content="1792663200\.a{64}">/);assert.match(html,/<p id="result" role="status" aria-live="polite"><\/p>/);
  assert.match(html,/<style nonce="synthetic-nonce">/);assert.match(html,/<script nonce="synthetic-nonce">void 0<\/script>/);
  assert.ok(STYLES.includes('.scroll{overflow-x:auto}')&&STYLES.includes('.scroll:focus-visible'));
  assert.doesNotMatch(html,/ style="|<img|data:|https?:\/\/|@import|url\((?!#)/);
  assert.ok(!html.includes('<script>alert(1)')&&html.includes('&lt;script&gt;alert(1)&lt;/script&gt;&quot;&#39;&amp;'));
  assert.equal((html.match(/nonce="/g)??[]).length,2);
  assert.match(STYLES,/@media \(prefers-reduced-motion:no-preference\)/);assert.match(STYLES,/@media \(forced-colors:active\)/);
  assert.doesNotMatch(html,/class="(?:kpi|pill|swatch) (?:good|warning|critical|neutral|info)"/);
  assert.match(html,/href="#main"/);assert.match(html,/<main id="main">/);
});

test('Console UI navigation groups features, marks the current page and hides only disabled optional entries',()=>{
  const self=navigation('','devices',{support:true,web:false,provision:true}),customer=navigation('/tenants/tenant-a/installation-a','overview',{});
  for(const href of ['/','/devices','/enrollments','/provisioning','/audit','/support'])assert.ok(self.includes(`href="${href}"`),href);
  assert.ok(!self.includes('/web/observations'));assert.match(self,/href="\/devices" aria-current="page"/);assert.equal((self.match(/aria-current/g)??[]).length,1);
  assert.ok(!navigation('','devices',{provision:false}).includes('/provisioning'));
  assert.ok(customer.includes('href="/tenants/tenant-a/installation-a/audit"')&&!customer.includes('/support"'));
  assert.match(navigation('','',{web:true}),/href="\/web\/observations"/);
});

test('Console UI charts are labeled SVG with a table view, legends, icons and no color-only meaning',()=>{
  const info=stateBars({key:'info',title:'情報',items:[{label:'処理中',value:1,tone:'info'}]});
  assert.match(info,/mark-info/);assert.match(STYLES,/\.mark-info\{fill:var\(--brand\)\}/);assert.match(STYLES,/\.swatch\.tone-info\{background:var\(--brand\)\}/);
  const bar=statusBar({key:'fresh',title:'通信の鮮度',empty:'端末なし',segments:[{label:'オンライン',value:3,tone:'good'},{label:'遅延',value:1,tone:'warning'},{label:'オフライン',value:0,tone:'critical'},{label:'未接続',value:2,tone:'neutral'}]});
  assert.match(bar,/<svg[^>]+role="group"[^>]+aria-labelledby="fig-fresh-\d+"/);assert.match(bar,/<details class="data"><summary>数値を表で見る<\/summary>/);
  assert.match(bar,/class="legend"/);assert.equal((bar.match(/<g class="mark"/g)??[]).length,3);assert.match(bar,/計 6台/);
  for(const icon of ['●','▲','■','○'])assert.ok(bar.includes(icon),icon);
  const act=activityChart({key:'audit',title:'監査件数',points:[{bucket:'2026-10-23',count:4},{bucket:'2026-10-24',count:0}]});
  assert.match(act,/最大 4件/);assert.match(act,/2026-10-24（UTC日）/);assert.equal((act.match(/class="mark-brand grow-y"/g)??[]).length,1);
  const states=stateBars({key:'case',title:'案件',empty:'なし',items:[{label:'open',value:2,tone:'good'},{label:evil,value:1}]});
  assert.ok(states.includes('&lt;script&gt;')&&!states.includes('<script>'));
  for(const svg of [bar,act,states].join('').match(/<svg[^>]*>/g))assert.match(svg,/aria-labelledby|aria-label/);
});

test('Console UI meters and empty states never throw and always print the numbers',()=>{
  assert.match(meter({label:'本日の受付',used:950,limit:1000}),/pill tone-critical[\s\S]*95%[\s\S]*950 \/ 1,000 件/);
  assert.match(meter({label:'本日の受付',used:700,limit:1000}),/pill tone-warning/);assert.match(meter({label:'本日の受付',used:1,limit:1000}),/pill tone-good/);
  assert.match(meter({label:'本日の受付',used:5,limit:0}),/上限未設定/);
  assert.match(statusBar({key:'x',title:'t',segments:[],empty:'端末はまだ登録されていません。'}),/class="empty">端末はまだ登録されていません。/);
  assert.match(activityChart({key:'x',title:'t',points:[]}),/記録はありません。/);assert.match(stateBars({key:'x',title:'t',items:[{label:'a',value:0}],empty:'案件なし'}),/案件なし/);
  assert.match(table({caption:'c',columns:[{label:'a'}],rows:[],empty:'行なし'}),/<p class="empty">行なし<\/p>/);
  assert.match(attentionList([]),/対応が必要な項目はありません。/);
});

test('Console UI tables, KPI tiles, facts and flags escape every value and keep accessible structure',()=>{
  const t=table({caption:'端末',columns:[{label:'別名'},{label:'件数',num:true}],rows:[[evil,{html:pill('good','有効')}]],empty:'なし'});
  assert.match(t,/role="region" aria-label="端末" tabindex="0"/);assert.match(t,/<caption>端末<\/caption>/);assert.equal((t.match(/<th scope="col"/g)??[]).length,2);
  assert.ok(t.includes('&lt;script&gt;')&&t.includes('<span class="pill tone-good">'));
  assert.ok(kpiRow([{label:evil,value:3,unit:'台',tone:'critical',href:'/devices'}]).includes('&lt;script&gt;'));
  assert.ok(facts([[evil,evil]]).includes('&lt;script&gt;'));assert.match(featureFlags([{label:'診断',on:false}]),/無効/);
  assert.equal(escapeHTML(null),'未取得');assert.match(pill('unknown-tone','x'),/pill tone-neutral/);
  assert.match(attentionList([{tone:'critical',status:'オフライン',title:evil,detail:'24時間超',href:'/devices/x'}]),/&lt;script&gt;[\s\S]*href="\/devices\/x"/);
});
