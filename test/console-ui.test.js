import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { escapeHTML, shell, navigation, pill, panel, kpiRow, table, statusBar, meter, activityChart, stateBars, attentionList, featureFlags, facts, STYLES, RUNTIME, statusBanner, sparkline, heatmap, eventRiver, vitalGlyph, vitalStrip, arrange, filterBox, deviceCards, sectionize, entityHeader, tabs, factGroups, icon, note, tileGrid, miniBar } from '../fleet/console-ui.js';

// Synthetic values only; the module never touches DB, env or network.
const evil='<script>alert(1)</script>"\'&';
const page=content=>shell({title:'概要',content,csrf:'1792663200.'+'a'.repeat(64),nonce:'synthetic-nonce',active:'overview',flags:{support:true,web:false},script:'void 0',updatedAt:'2026/10/24 15:00'});

test('Console UI shell keeps the existing page contract and CSP-safe output',()=>{
  const html=page(panel('端末',table({caption:'端末',columns:[{label:'別名'}],rows:[[evil]],empty:'なし'})));
  assert.match(html,/<html lang="ja">/);assert.match(html,/<meta name="csrf" content="1792663200\.a{64}">/);assert.match(html,/<p id="result" role="status" aria-live="polite"><\/p>/);
  assert.match(html,/<style nonce="synthetic-nonce">/);assert.ok(html.includes(`<script nonce="synthetic-nonce">void 0\n;${RUNTIME}</script>`)&&RUNTIME.startsWith('try{')&&RUNTIME.endsWith('catch(e){}'),'page script runs first; the shared enhancement is isolated in the one nonce\'d script');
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

test('Console UI briefing banner states the worst tone in words with per-tone counts and never claims clear while items remain',()=>{
  const clear=statusBanner([],{stats:[{icon:'signal',label:evil,value:evil}]});
  assert.match(clear,/banner tone-good/);assert.ok(clear.includes('人の確認が必要な項目はありません')&&!clear.includes('href="#attention"'));
  assert.match(clear,/<ul class="stats"><li><svg class="ico"[\s\S]*?<\/svg>&lt;script&gt;/);assert.ok(!clear.includes('<script>'));
  const bad=statusBanner([{tone:'warning'},{tone:'critical'},{tone:'critical'},{tone:'bogus'}]);
  assert.match(bad,/banner tone-critical/);assert.ok(bad.includes('要対応の項目があります')&&bad.includes('要対応 2件')&&bad.includes('注意 1件')&&bad.includes('href="#attention"'));
  assert.match(statusBanner([{tone:'neutral'}]),/確認が必要な項目があります/);
});

test('Console UI vital glyph keeps each evidence axis separate, names every value and marks unknown without color alone',()=>{
  const g=vitalGlyph([['通信','good','オンライン'],['プロセス','critical','停止中'],['時計','bogus',evil],['観測','warning','遅延']],'合成Mac');
  assert.equal((g.match(/<path class="ring-/g)??[]).length,4);assert.match(g,/ring-neutral/);assert.match(STYLES,/\.ring-neutral\{[^}]*stroke-dasharray/);
  assert.match(g,/aria-label="合成Mac — 通信: オンライン、プロセス: 停止中、/);assert.ok(g.includes('■')&&!g.includes('<script>'));
  assert.equal(vitalGlyph([]),'');
  const strip=vitalStrip([{href:'/devices/a',alias:'A',vitals:[['通信','good','ok']]},{href:'/devices/b',alias:'B',vitals:[['通信','critical','offline']]}]);
  assert.ok(strip.indexOf('/devices/b')<strip.indexOf('/devices/a'),'worst device first');
  assert.match(deviceCards([{href:'/devices/a',alias:'A',vitals:[['通信','good','ok']]}],{id:'device-cards'}),/id="device-cards"[\s\S]*class="vital"[\s\S]*data-search-item="A"/);
});

test('Console UI event river, heatmap and sparkline are labeled, focusable, escaped and keep a table view',()=>{
  const bins=[{label:'10-22 00〜04時',dayStart:'10-22'},{label:'10-22 04〜08時'}];
  const river=eventRiver({key:'r',title:'全領域',bins,lanes:[{label:'端末・登録',cells:[{count:3,detail:evil},{count:0}]},{label:'支援・診断',cells:[{count:0},{count:1}]}]});
  assert.equal((river.match(/<g class="mark" tabindex="0" role="img"/g)??[]).length,2);assert.match(river,/aria-label="端末・登録 10-22 00〜04時: 3件"/);
  assert.ok(river.includes('数値を表で見る')&&river.includes('&lt;script&gt;')&&!river.includes('<script>'));
  assert.match(eventRiver({key:'r',title:'t',bins,lanes:[{label:'a',cells:[{count:0},{count:0}]}]}),/class="empty"/);
  const heat=heatmap({key:'h',title:'時間帯',rows:[{label:'10-22',cells:Array.from({length:24},(_,h)=>h===9?8:h===10?1:0)}]});
  assert.equal((heat.match(/<g class="mark"/g)??[]).length,24);assert.match(heat,/class="heat-4"/);assert.match(heat,/class="heat-1"/);assert.match(heat,/10-22 09時台: 8件/);assert.match(heat,/9時台（8件）/);
  assert.match(heatmap({key:'h',title:'t',rows:[]}),/記録はありません。/);
  assert.match(sparkline([0,3,1],'推移'),/role="img" aria-label="推移: 最小 0 \/ 最大 3 \/ 最新 1"/);assert.equal(sparkline([1],'x'),'');
  assert.match(kpiRow([{label:'監査',value:4,trend:{values:[1,3]}}]),/class="spark"/);
  for(const out of [river,heat])assert.doesNotMatch(out,/ style="|<img|data:/);
});

test('Console UI arranges sections by severity, stays usable without script and themes both modes from tokens',()=>{
  assert.equal(arrange([['good','A'],['warning','B'],['critical','C'],['good',''],['warning','D']]),'<div class="flow">C\nB\nD\nA</div>');
  const box=filterBox({target:'audit-table'});assert.match(box,/data-enhanced hidden/);assert.match(box,/data-filter="audit-table"/);assert.match(box,/<output aria-live="polite">/);
  const t=table({caption:'監査',id:'audit-table',sortable:true,columns:[{label:'時刻'}],rows:[[{text:evil,sort:5}]],empty:'なし'});
  assert.match(t,/id="audit-table"/);assert.match(t,/<table data-sortable>/);assert.match(t,/<td data-sort="5">&lt;script&gt;/);
  const html=page('');
  assert.match(html,/<dialog class="palette"/);assert.equal((html.match(/data-enhanced hidden/g)??[]).length,5,'menu, search, full-width, theme and reload controls appear only once the script runs');assert.match(html,/data-reload[\s\S]*?再読み込み/);assert.match(html,/<span data-age><\/span>/);
  assert.match(STYLES,/@media \(prefers-color-scheme:dark\)\{:root:not\(\[data-theme="light"\]\)/);assert.match(STYLES,/:root\[data-theme="dark"\]\{color-scheme:dark/);
  assert.doesNotMatch(STYLES.replace(/:root[^}]*\}/g,'').replace(/\{color-scheme:dark[^}]*\}/g,''),/#[0-9a-f]{6}\b/i,'colors outside the token blocks would not follow the theme');
  assert.doesNotMatch(RUNTIME,/innerHTML|insertAdjacentHTML|document\.write|eval\(|fetch\(/);
  assert.match(STYLES,/\[hidden\]\{display:none!important\}/,'script-only controls stay hidden without script even when a class sets display');
});

test('Console UI sectionize cards every top-level heading, leaves nested headings alone and fails safe on unbalanced markup',()=>{
  const flat='<p>lead</p><h2>一覧</h2><p>a</p><div><h2>nested</h2></div><h2>操作</h2><form><label>x <input name="x"></label><br></form>';
  const out=sectionize(flat);
  assert.ok(out.startsWith('<p>lead</p><div class="flow"><section class="panel" id="sec-1" aria-labelledby="sec-1-h"><h2 id="sec-1-h">一覧</h2>'));
  assert.equal((out.match(/<section class="panel"/g)??[]).length,2);assert.ok(out.includes('<div><h2>nested</h2></div>'),'a heading inside another element is not a section boundary');
  assert.ok(out.endsWith('</form></section></div>'));assert.equal(out.replace(/<\/?section[^>]*>|<div class="flow">| id="sec-\d-h"/g,'').replace(/<\/div>$/,''),flat,'only wrappers are added');
  const paneled=panel('既存',`<p>x</p>`,{id:'a'});assert.equal(sectionize(paneled),paneled,'existing panels are untouched');
  for(const broken of ['<h2>a</h2><div><p>x</p>','<h2>a</h2></div>','<p>no headings</p>'])assert.equal(sectionize(broken),broken);
  const html=page('<h2>一覧</h2><p>a</p>');assert.match(html,/<main id="main">[\s\S]*<section class="panel" id="sec-1"/);
});

test('Console UI entity header, tabs and fact groups escape values and mark exactly one current tab',()=>{
  const head=entityHeader({title:evil,glyph:vitalGlyph([['通信','good','ok']]),pills:[['good','有効']],meta:{html:'端末ID <code>x</code>'}});
  assert.ok(head.includes('&lt;script&gt;')&&!head.includes('<script>')&&head.includes('<code>x</code>')&&head.includes('class="vital"'));
  const nav=tabs([{href:'/devices/a',label:'詳細'},{href:'/devices/a/inventory',label:evil,current:true}],'端末の画面');
  assert.match(nav,/<nav class="tabs" aria-label="端末の画面">/);assert.equal((nav.match(/aria-current="page"/g)??[]).length,1);assert.ok(!nav.includes('<script>'));
  const groups=factGroups([['接続',[['通信',evil]],'connection'],['版',[['Python','3.14']],'runtime']]);
  assert.equal((groups.match(/<section class="panel/g)??[]).length,2);assert.match(groups,/id="connection"/);assert.ok(!groups.includes('<script>'));
});

test('Console UI tables carry row keys for one-click chips and offer a CSV of the shown rows only when the script runs',()=>{
  const box=filterBox({target:'t',chips:[{key:'critical',label:evil,tone:'critical',count:2},{key:'good',label:'正常',tone:'bogus',count:'x'}]});
  assert.match(box,/role="group" aria-label="状態で絞り込み"/);assert.match(box,/class="chip tone-critical" data-filter-key="critical" aria-pressed="false">&lt;script&gt;[\s\S]*?<span>2<\/span>/);assert.match(box,/class="chip tone-neutral" data-filter-key="good"[^>]*>正常 <span>0<\/span>/);assert.ok(!box.includes('<script>'));
  assert.ok(!filterBox({target:'t'}).includes('class="chips"'));
  const sorted=table({caption:'接続先',id:'t',sortable:true,keys:['critical',evil],columns:[{label:'名前'}],rows:[['a'],['b']],empty:'なし'});
  assert.match(sorted,/<tr data-key="critical"><td>a<\/td><\/tr><tr data-key="&lt;script&gt;[^"]*"><td>b<\/td>/);assert.match(sorted,/<\/table><\/div><p class="table-tools" data-enhanced hidden><button type="button" class="tool" data-csv>/);
  const plain=table({caption:'接続先',columns:[{label:'名前'}],rows:[['a']],empty:'なし'});assert.ok(!plain.includes('data-csv')&&!plain.includes('data-key'));
  for(const hook of ['data-filter-key','[data-csv]','text/csv','[data-reload]','location.reload()',"nodeName==='BR'"])assert.ok(RUNTIME.includes(hook),hook);
  assert.ok(!/replace\(\/\\s\+\/g/.test(RUNTIME),'CSV keeps the spacing of the cell text');
  assert.ok(RUNTIME.includes("/^[=+\\-@]/"),'cells a spreadsheet would run as a formula are exported as text');
});

test('Console UI icons are inline SVG, explanations fold away without losing their text, and tiles and mini bars never rely on color alone',()=>{
  assert.match(icon('devices'),/^<svg class="ico" viewBox="0 0 24 24" aria-hidden="true" focusable="false">/);assert.equal(icon('no-such-icon'),'');assert.equal(icon('__proto__'),'');
  const withHint=panel('端末','<p>x</p>',{id:'devices',icon:'devices',description:evil});
  assert.match(withHint,/<h2 id="devices-h"><svg class="ico"[\s\S]*?<\/svg>端末<\/h2><details class="hint"><summary>[\s\S]*?補足<\/span><\/summary><p class="meta">&lt;script&gt;/);assert.ok(!withHint.includes('<script>'));
  const folded=note(evil,'<p>本文は7日保持します。</p>');assert.match(folded,/^<details class="note"><summary>/);assert.ok(folded.includes('本文は7日保持します。')&&!folded.includes('<script>')&&!folded.includes(' open'));
  assert.equal(sectionize(`<h2>一覧</h2>${folded}${icon('audit')}`).match(/<section class="panel"/g).length,1,'icons and folded notes keep the markup balanced');
  const tiles=tileGrid([{href:'/tenants/a/x/',label:'a / x',tone:'good',detail:'正常 3台'},{href:'/tenants/b/y/',label:evil,tone:'critical',detail:'要対応 1台'},{href:'/tenants/c/z/',label:'c / z',tone:'bogus'}],{label:'接続先の状態'});
  assert.ok(tiles.indexOf('/tenants/b/y/')<tiles.indexOf('/tenants/c/z/')&&tiles.indexOf('/tenants/c/z/')<tiles.indexOf('/tenants/a/x/'),'worst first, unknown before healthy');
  assert.match(tiles,/class="tone-critical"[^>]*aria-label="[^"]*要対応 1台"/);assert.ok(tiles.includes('■')&&tiles.includes('class="tone-neutral"')&&!tiles.includes('<script>'));assert.equal(tileGrid([]),'');
  assert.match(STYLES,/\.tiles \.tone-neutral[^{]*\{background:repeating-linear-gradient/);
  const plain=tileGrid([{label:'d / w',tone:'warning',detail:'要確認 1台'}]);assert.match(plain,/<li><span class="tone-warning" role="img" title="d \/ w: 要確認 1台" aria-label="d \/ w: 要確認 1台">/);assert.ok(!plain.includes('<a '),'no href, no link');
  const bar=miniBar([{label:'オンライン',value:3,tone:'good'},{label:'オフライン',value:1,tone:'critical'},{label:'未接続',value:0,tone:'neutral'}]);
  assert.match(bar,/role="img" aria-label="オンライン 3台、オフライン 1台"/);assert.equal((bar.match(/<rect /g)??[]).length,2);assert.match(miniBar([]),/—/);
  const portfolio=navigation('','tenants',{customer:true,portfolio:true}),member=navigation('/tenants/a/x','overview',{customer:true});
  assert.match(portfolio,/href="\/tenants" aria-current="page"/);assert.ok(!portfolio.includes('href="/devices"')&&!portfolio.includes('href="/"'));
  assert.ok(navigation('','tenants',{customer:true,portfolio:true,self:true}).includes('href="/"'));
  assert.ok(member.includes('href="/tenants"')&&member.includes('href="/tenants/a/x/devices"'));assert.ok(!navigation('','overview',{}).includes('/tenants'));
  assert.match(RUNTIME,/data-nav-toggle/);assert.match(STYLES,/:root\[data-nav="closed"\] \.side nav\{display:none\}/);
});

test('Console UI runtime supplies the __name helper that the Worker bundler injects',()=>{
  // keepNames付きのbundleと同じ形にした本体を、配信する外枠へ入れて実行する。
  const start=RUNTIME.indexOf('function consoleRuntime'),end=RUNTIME.lastIndexOf('})();')+1,seen=[];
  const bundled=RUNTIME.slice(0,start)+"function consoleRuntime(){const f=__name(()=>'ran','f');seen.push(f());}"+RUNTIME.slice(end);
  vm.runInNewContext(bundled,{seen});assert.deepEqual(seen,['ran']);
});
