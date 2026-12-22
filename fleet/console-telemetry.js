import { telemetryEnabled, telemetryFleetView } from './telemetry.js';
import { escapeHTML, pill, panel, kpiRow, table, statusBar, meter, activityChart, vitalStrip, stateBars, attentionList, facts, filterBox } from './console-ui.js';
import { ago, codeCell, deviceView, fmtBytes, fmtSeconds, jst, short, STATUS_TONES, when, whenCell } from './console-format.js';

// 端末telemetryの表示（端末詳細と全端末集計）。読取りは telemetry.js、値の整形は console-format.js が持つ。
const TELEMETRY_SECTION_LABELS=[['hardware','ハードウェア'],['operations','稼働状態'],['host','ホスト資源'],['logs','ログ'],['mcs','MCS健全性'],['llm','ローカルLLM'],['errors','エラー集計'],['performance','容量・性能'],['jobs','ジョブ滞留'],['extraction','抽出カバレッジ'],['release','版・実行環境']];
const TELEMETRY_TONE_RANK={critical:3,warning:2,info:1,neutral:1,good:0};
const TELEMETRY_STATE_TEXT={critical:'要対応',warning:'注意',info:'情報',neutral:'不明',good:'正常'};
const TELEMETRY_FRESH_MS=2*3600000,TELEMETRY_LATE_MS=26*3600000,TELEMETRY_QUEUE_STALLED_SECONDS=6*3600,TELEMETRY_DISK_MIN_MB=10240;
const extractionRatio=x=>Number.isFinite(x?.current)&&Number.isFinite(x?.eligible)&&x.eligible>0?Math.round(x.current/x.eligible*1000)/10:undefined;
const telemetrySectionNames=sections=>TELEMETRY_SECTION_LABELS.filter(([key])=>sections?.[key]).map(([,label])=>label);
const telemetryHealthTone=value=>value==='failed'?'critical':value==='degraded'?'warning':value==='ok'?'good':'neutral';
const telemetryQueues=j=>[['semantic',j?.semantic_pending,j?.semantic_oldest_age_seconds],['extract QC',j?.extract_qc_pending,j?.extract_qc_oldest_age_seconds],['通知',j?.notification_pending_cards,j?.notification_oldest_pending_age_seconds]];
const stalledQueueNames=j=>telemetryQueues(j)
  .filter(([,pending,age])=>(pending??0)>0&&(age??0)>=TELEMETRY_QUEUE_STALLED_SECONDS).map(([name])=>name);
// 待機件数が1つでも欠けた報告や、待機があるのに待機時間が無い報告からは、滞留なしと判断しない。
const queueKnown=j=>telemetryQueues(j).every(([,pending,age])=>pending===0||pending!==undefined&&age!==undefined);
// 最新reportの固定条件はここだけで判定し、バイタル・端末詳細・全端末集計は同じ結果を表示用の文へ変える。
const healthFinding=(key,value)=>value==='failed'||value==='degraded'?{key,tone:telemetryHealthTone(value),value}:null;
function telemetryFindings(s) {
  const errors=s.errors?.total??0,disk=s.performance?.disk_free_mb,stalled=stalledQueueNames(s.jobs);
  return [errors>0&&{key:'error',tone:'warning',value:errors},
    (disk??Infinity)<TELEMETRY_DISK_MIN_MB&&{key:'disk',tone:'critical',value:disk},
    stalled.length&&{key:'queue',tone:'warning',value:stalled.join('、')},
    healthFinding('mcs',s.mcs?.health_overall),
    ['failed','session_expired'].includes(s.mcs?.run_status)&&{key:'run',tone:'warning',value:s.mcs.run_status},
    healthFinding('llm',s.llm?.health)].filter(Boolean);
}
const FINDING_DETAIL={error:['エラー集計',v=>`直近窓で ${v} 件`,'#errors'],disk:['ディスク空き',v=>`空き ${v}MB。10GiB未満です`,'#performance'],queue:['ジョブ滞留',v=>`6時間以上の待機: ${v}`,'#jobs'],
  mcs:['MCS健全性',v=>`${v} と報告されています`,'#mcs'],run:['MCS実行状態',v=>`${v} と報告されています`,'#mcs'],llm:['ローカルLLM',v=>`${v} と報告されています`,'#llm']};
const FINDING_FLEET={error:v=>`直近窓で ${v} 件`,disk:v=>`空き ${v}MB`,queue:v=>`滞留: ${v}`,mcs:v=>`MCS健全性が ${v} です`,run:v=>`MCS実行状態が ${v} です`,llm:v=>`ローカルLLMが ${v} です`};
const telemetryAgeText=ms=>fmtSeconds(Math.floor(Math.max(0,ms)/1000));
const telemetryAgeTone=age=>age<=TELEMETRY_FRESH_MS?'good':age<=TELEMETRY_LATE_MS?'warning':'critical';
// 報告に無い値は0件や余裕ありと読み替えず、不明として出す。
const measured=(value,finding,text)=>value===undefined?['neutral','未取得']:[finding?.tone??'good',text(value)];
function telemetryVitals(sections,receivedAt,now){
  const age=typeof receivedAt==='number'?now-receivedAt:null;
  if(!sections){
    const text=age===null?'未受信':'未取得';
    return [['受信',age===null?'neutral':telemetryAgeTone(age),age===null?text:telemetryAgeText(age)],...['error','容量','queue','MCS','LLM'].map(label=>[label,'neutral',text])];
  }
  const found=Object.fromEntries(telemetryFindings(sections).map(f=>[f.key,f]));
  return [
    ['受信',age===null?'neutral':telemetryAgeTone(age),age===null?'未取得':telemetryAgeText(age)],
    ['error',...measured(sections.errors?.total,found.error,n=>`${n}件`)],
    ['容量',...measured(sections.performance?.disk_free_mb,found.disk,n=>`空き${n}MB`)],
    ['queue',...measured(found.queue||queueKnown(sections.jobs)?sections.jobs:undefined,found.queue,()=>found.queue?`滞留: ${found.queue.value}`:'滞留なし')],
    ['MCS',found.mcs?.tone??found.run?.tone??telemetryHealthTone(sections.mcs?.health_overall),[sections.mcs?.health_overall??'未取得',found.run?.value].filter(Boolean).join(' / ')],
    ['LLM',telemetryHealthTone(sections.llm?.health),sections.llm?.health??'未取得'],
  ];
}
const telemetryWorst=vitals=>vitals.reduce((worst,[,t])=>TELEMETRY_TONE_RANK[t]>TELEMETRY_TONE_RANK[worst]?t:worst,'good');
function telemetrySignals(s,latest,now){
  const age=now-latest.received_at,found=telemetryFindings(s).map(({key,tone,value})=>{const [title,text,href]=FINDING_DETAIL[key];return {tone,status:key,title,detail:text(value),href};});
  return [age>TELEMETRY_LATE_MS&&{tone:'critical',status:'遅延',title:'telemetry受信',detail:`最終受信から${telemetryAgeText(age)}。26時間を超えています`,href:'#latest'},...found,
    s.release?.installed_commit&&s.release?.loaded_commit&&s.release.installed_commit!==s.release.loaded_commit&&{tone:'info',status:'version',title:'配備版と実行中の版',detail:'commitが一致していません',href:'#release'}].filter(Boolean);
}
// 端末telemetryの表示。受信済みsectionだけを出し、未受信を正常と表示しない。推移は保持中の受信履歴(最大20件)から作る。
export function telemetryContent(hub,v,now){
  const latest=v.latest,s=latest?.sections??{};
  const pick=(o,labels,fmt={})=>labels.filter(([k])=>o[k]!==undefined).map(([k,l])=>[l,fmt[k]?fmt[k](o[k]):o[k]]);
  let content=hub;
  if(!latest)content+=v.lastReceivedAt===null?'<p class="empty">テレメトリは未受信です。</p>'
    :panel('最新レポートの整理',attentionList([{tone:telemetryAgeTone(now-v.lastReceivedAt),status:'遅延',title:'telemetry受信',detail:`最終受信から${telemetryAgeText(now-v.lastReceivedAt)}。レポート本文は残っていません`,href:'#reports'}],''),{id:'summary',icon:'pulse'});
  else {
    const history=[...v.reports].reverse(),series=(section,key)=>history.map(r=>r.sections?.[section]?.[key]).filter(Number.isFinite);
    const metricTile=(label,value,unit,toneValue,icon,values=[])=>({label,value,unit,icon,tone:toneValue,hint:values.length>1?`直近 ${values.length} 件`:'',trend:values.length>1?{values,label:`${label}の推移`}:null});
    const tile=(section,key,label,unit,tone,icon)=>{const value=s[section]?.[key];if(value===undefined)return null;return metricTile(label,value,unit,tone(value),icon,series(section,key));};
    const kpis=[
      tile('errors','total',`エラー（直近${s.errors?.window_seconds??'—'}秒）`,'件',n=>n?'warning':'good','alert'),
      tile('jobs','semantic_pending','semantic待機','件',()=>'info','queue'),
      tile('jobs','notification_unsettled_attempts','通知未確定','件',n=>n?'warning':'good','bell'),
      tile('host','mem_free_pct','メモリ空き','%',()=>'info','cpu'),
    ].filter(Boolean);
    const diskFree=s.performance?.disk_free_mb;
    if(Number.isFinite(diskFree))kpis.splice(1,0,metricTile('ディスク空き',Math.round(diskFree/1024*10)/10,'GiB',diskFree<TELEMETRY_DISK_MIN_MB?'critical':'info','disk',series('performance','disk_free_mb').map(v=>Math.round(v/1024*10)/10)));
    const slots=s.llm;
    if(Number.isFinite(slots?.slots_busy))kpis.push(metricTile('LLM slot',Number.isFinite(slots.slots_total)?`${slots.slots_busy}/${slots.slots_total}`:slots.slots_busy,'','info','cpu',series('llm','slots_busy')));
    const ratio=extractionRatio(s.extraction),ratioSeries=history.map(r=>extractionRatio(r.sections?.extraction)).filter(Number.isFinite);
    if(ratio!==undefined)kpis.push(metricTile('抽出カバレッジ',ratio,'%','info','chart',ratioSeries));
    const present=telemetrySectionNames(s),absent=TELEMETRY_SECTION_LABELS.filter(([key])=>!s[key]).map(([,label])=>label);
    const summary=panel('最新レポートの整理',`<div class="grid-2"><div><h3>固定条件での確認事項</h3>${attentionList(telemetrySignals(s,latest,now),'error・容量・滞留・実行状態の確認事項はありません。')}</div><div><h3>報告の範囲</h3>${facts([['reportに含まれる項目',`${present.length}/${TELEMETRY_SECTION_LABELS.length}`],['含まれる項目',present.join('、')||'なし'],['含まれない項目',absent.join('、')||'なし']])}</div></div>`,{id:'summary',icon:'pulse'});
    const execution=[panel('最新レポート',facts([['レポートID',codeCell(latest.report_id)],['sequence',latest.sequence],['観測（Mac）',when(latest.observed_at,now)],['受信（中央）',when(latest.received_at,now)]]),{id:'latest',icon:'pulse'})],resources=[],processing=[];
    if(s.operations){const o=s.operations;execution.push(panel('稼働状態',facts(pick(o,[['uptime_seconds','稼働時間'],['boot_id','起動ID']],{uptime_seconds:fmtSeconds,boot_id:codeCell}))
      +(o.services?.length?table({caption:'サービス',columns:[{label:'サービス'},{label:'状態'}],rows:o.services.map(x=>[x.name,{html:pill(STATUS_TONES.process[x.state]??'neutral',x.state)}]),empty:'サービスの報告はありません。'}):''),{id:'operations',icon:'clock'}));}
    if(s.mcs){const m=s.mcs;execution.push(panel('MCS健全性',facts(pick(m,[['health_overall','健全性'],['run_status','実行状態'],['backup_state','バックアップ状態'],['last_ok_age_seconds','最後の正常観測からの経過']],{last_ok_age_seconds:fmtSeconds}))
      +(m.state_reasons?.length?`<p>状態理由: ${m.state_reasons.map(x=>`<code>${escapeHTML(x)}</code>`).join(' ')}</p>`:''),{id:'mcs',icon:'shield'}));}
    if(s.llm){const l=s.llm,slotMeter=Number.isFinite(l.slots_total)&&l.slots_total>0&&Number.isFinite(l.slots_busy)?meter({label:'slot使用',used:l.slots_busy,limit:l.slots_total,unit:'件'}):'';
      execution.push(panel('ローカルLLM',facts(pick(l,[['health','状態'],['slots_total','slot総数'],['slots_busy','slot使用中'],['down_for_seconds','停止からの経過']],{down_for_seconds:fmtSeconds}))+slotMeter,{id:'llm',icon:'cpu'}));}
    if(s.release)execution.push(panel('版・実行環境',facts(pick(s.release,[['runtime_mode','実行モード'],['installed_commit','配備版（commit）'],['loaded_commit','実行中の版（commit）'],['python_version','Python'],['macos_version','macOS']],{installed_commit:codeCell,loaded_commit:codeCell})),{id:'release',icon:'tag'}));
    if(s.hardware){const h=s.hardware,disk=Number.isFinite(h.disk_total_bytes)&&Number.isFinite(h.disk_free_bytes);
      resources.push(panel('ハードウェア',facts(pick(h,[['chip','CPU'],['model','機種'],['memory_bytes','メモリ'],['os_name','OS'],['os_version','OSバージョン'],['disk_total_bytes','ディスク総量'],['disk_free_bytes','ディスク空き']],{memory_bytes:fmtBytes,disk_total_bytes:fmtBytes,disk_free_bytes:fmtBytes}))
        +(disk?meter({label:'ディスク使用量',used:Math.round((h.disk_total_bytes-h.disk_free_bytes)/1073741824),limit:Math.round(h.disk_total_bytes/1073741824),unit:'GiB'}):''),{id:'hardware',icon:'cpu'}));}
    if(s.host){const h=s.host,memoryUse=Number.isFinite(h.mem_free_pct)?Math.round((100-h.mem_free_pct)*10)/10:undefined,swap=Number.isFinite(h.swap_total_mb)&&h.swap_total_mb>0&&Number.isFinite(h.swap_used_mb);
      resources.push(panel('ホスト資源',facts(pick(h,[['cpu_count','CPUコア数'],['load1','load平均（1分）'],['load5','load平均（5分）'],['load15','load平均（15分）'],['mem_total_bytes','メモリ総量'],['mem_free_pct','メモリ空き'],['swap_used_mb','swap使用（MB）'],['swap_total_mb','swap総量（MB）']],{mem_total_bytes:fmtBytes,mem_free_pct:v=>`${v}%`}))
        +(memoryUse!==undefined?meter({label:'メモリ使用',used:memoryUse,limit:100,unit:'%'}):'')
        +(swap?meter({label:'swap使用',used:h.swap_used_mb,limit:h.swap_total_mb,unit:'MB'}):''),{id:'host',icon:'cpu'}));}
    if(s.performance)resources.push(panel('容量・性能カウンタ',facts(pick(s.performance,[['disk_free_mb','ディスク空き（MB）'],['ledger_bytes','ledgerサイズ'],['ledger_free_bytes','ledger空きページ'],['ledger_wal_bytes','ledger WAL'],['snapshot_age_s','snapshot経過'],['manual_backup_bytes','手動backup']],{ledger_bytes:fmtBytes,ledger_free_bytes:fmtBytes,ledger_wal_bytes:fmtBytes,manual_backup_bytes:fmtBytes,snapshot_age_s:fmtSeconds})),{id:'performance',icon:'disk'}));
    if(s.errors){const e=s.errors;processing.push(panel(`エラー集計（直近${e.window_seconds}秒）`,`<p>合計 ${escapeHTML(e.total)} 件${e.truncated?` / source集計省略 ${escapeHTML(e.truncated)} 件`:''}</p>${stateBars({key:'errors',title:'event別の回数',unit:'回',items:e.by_source.map(x=>({label:x.source,value:x.count})),empty:'error/criticalイベントはありません。'})}`,{id:'errors',icon:'alert'}));}
    if(s.jobs){const j=s.jobs,queues=[['semantic_pending','semantic待機'],['extract_qc_pending','extract QC待機'],['notification_pending_cards','通知カード待機'],['notification_queued_renders','通知render待機'],['notification_unknown_renders','通知render不明'],['notification_unsettled_attempts','通知未確定attempt']].filter(([k])=>j[k]!==undefined);
      processing.push(panel('ジョブ滞留',stateBars({key:'jobs',title:'待機中の件数',items:queues.map(([k,l])=>({label:l,value:j[k]})),empty:'待機中のジョブはありません。'})
        +facts(pick(j,[['semantic_oldest_age_seconds','semantic最長待機'],['extract_qc_oldest_age_seconds','extract QC最長待機'],['notification_oldest_pending_age_seconds','通知カード最長待機']],{semantic_oldest_age_seconds:fmtSeconds,extract_qc_oldest_age_seconds:fmtSeconds,notification_oldest_pending_age_seconds:fmtSeconds})),{id:'jobs',icon:'queue'}));}
    if(s.extraction){const x=s.extraction,coverageMeter=ratio!==undefined?meter({label:'抽出カバレッジ',used:x.current,limit:x.eligible,unit:'件'}):'';
      processing.push(panel('抽出世代カバレッジ',facts([...pick(x,[['current','現行世代で抽出済み'],['eligible','抽出対象'],['poison_gated','poison gateで保留']]),...(ratio!==undefined?[['現行世代のカバレッジ',`${ratio}%`]]:[])])+coverageMeter,{id:'extraction',icon:'chart'}));}
    const groups=[['実行状態',execution],['リソース',resources],['処理状況',processing]].filter(([,items])=>items.length);
    content+=`${kpis.length?`<div class="telemetry-kpis">${kpiRow(kpis)}</div>`:''}${summary}<div class="flow">${groups.map(([title,items])=>`<h2 class="flow-heading">${escapeHTML(title)}</h2>${items.join('')}`).join('')}</div>`;
    if(s.logs){const l=s.logs,tones={critical:'critical',error:'critical',warning:'warning',info:'info'};
      // messageは契約上任意だが現行senderは送らない。1件でもあれば列を出し、無ければ列ごと省略する
      // (常に「—」だけの列は観測価値がなく、 sender が要約を送る将来の契約能力も損なわない)。
      const hasMsg=l.entries.some(e=>e.message!==undefined);
      content+=panel(`ログ（直近${l.window_seconds}秒の窓 / 欠落${l.dropped??0}件）`,`${filterBox({target:'telemetry-logs',label:'ログを絞り込み',placeholder:hasMsg?'重大度・送信元・内容':'重大度・送信元'})}${table({caption:'ログ',id:'telemetry-logs',sortable:true,columns:[{label:'時刻'},{label:'重大度'},{label:'送信元'},...(hasMsg?[{label:'内容'}]:[])],rows:l.entries.map(e=>[{text:jst(e.at),sort:e.at},{html:pill(tones[e.level]??'neutral',e.level),sort:e.level},e.source,...(hasMsg?[e.message??'—']:[])]),empty:'この窓のログ項目はありません。'})}`,{id:'logs'});}
  }
  content+=panel('受信履歴（最新20件）',table({caption:'受信履歴',sortable:true,columns:[{label:'レポートID'},{label:'sequence',num:true},{label:'観測'},{label:'受信'},{label:'項目'}],rows:v.reports.map(r=>[codeCell(r.report_id.slice(0,8)),r.sequence,{text:jst(r.observed_at),sort:r.observed_at},{text:jst(r.received_at),sort:r.received_at},telemetrySectionNames(r.sections).join('、')||'なし']),empty:'履歴はありません。'}),{id:'reports'});
  return content;
}
export async function telemetryFleetPanel(env,s,repo,devices,now,prefix='',readGuard=null) {
  if(!telemetryEnabled(env))return '';
  const {latest,hourly}=await telemetryFleetView(s,repo,devices,now,readGuard);
  const deviceRows=devices.map(d=>deviceView(d,now)).map(v=>{
    const t=latest.get(v.device_id),sections=t?.sections??{},vitals=telemetryVitals(t?.sections??null,t?.received_at??null,now),worst=telemetryWorst(vitals);
    return {v,t,sections,vitals,worst};
  });
  const body=table({caption:'端末別telemetry最新集計',columns:[{label:'状態'},{label:'端末'},{label:'受信'},{label:'error数',num:true},{label:'semantic待機',num:true},{label:'通知未確定',num:true},{label:'空きMB',num:true},{label:'MCS'},{label:'LLM'},{label:'配備版'}],
    rows:deviceRows.map(({v,t,sections,vitals,worst})=>{
      const missing={text:'未受信',sort:0};
      return [{html:pill(worst,TELEMETRY_STATE_TEXT[worst])},{html:`<a href="${escapeHTML(prefix)}/devices/${escapeHTML(v.device_id)}/telemetry">${escapeHTML(v.alias)}</a>`},t?whenCell(t.received_at,now):missing,sections.errors?.total??'—',sections.jobs?.semantic_pending??'—',sections.jobs?.notification_unsettled_attempts??'—',sections.performance?.disk_free_mb??'—',vitals.find(([label])=>label==='MCS')[2],sections.llm?.health??'未取得',short(sections.release?.installed_commit??'—')];
    }),empty:'閲覧できる端末はありません。'});
  const stateCounts={critical:0,warning:0,neutral:0,good:0};
  const vitalItems=deviceRows.filter(({v})=>v.registration==='active').map(({v,t,vitals,worst})=>{
    stateCounts[worst]+=1;
    const problems=vitals.filter(([,tone])=>tone==='critical'||tone==='warning').map(([label,,value])=>`${label}: ${value}`).join(' / ');
    return {href:`${prefix}/devices/${v.device_id}/telemetry`,alias:v.alias,vitals,note:t?(problems||`最新受信 ${ago(t.received_at,now)}`):'telemetry未受信'};
  });
  const stateSummary=statusBar({key:'telemetry-device-state',title:'有効端末のtelemetry状態（最新report）',unit:'台',empty:'有効な端末はありません。',segments:[
    {label:'要対応',value:stateCounts.critical,tone:'critical'},
    {label:'注意',value:stateCounts.warning,tone:'warning'},
    {label:'不明または未受信',value:stateCounts.neutral,tone:'neutral'},
    {label:'確認事項なし',value:stateCounts.good,tone:'good'},
  ]});
  const trend=activityChart({key:'telemetry-errors',title:'error/critical負荷指標（直近24時間）',unit:'件',axisNote:'UTC時間',points:hourly.map(r=>({bucket:new Date(r.bucket_start).toISOString().slice(5,13).replace('T',' '),count:r.total??0}))});
  const versionCounts=new Map();
  for(const {t} of deviceRows) {
    if(!t)continue;
    const commit=short(t.sections?.release?.installed_commit)??'未取得';
    versionCounts.set(commit,(versionCounts.get(commit)??0)+1);
  }
  const versions=stateBars({key:'telemetry-versions',title:'配備版の分布（最新report）',unit:'台',items:[...versionCounts.entries()].map(([label,value])=>({label,value})),empty:'版情報はまだありません。'});
  const attention=deviceRows.filter(({v,t})=>t&&v.registration==='active').flatMap(({v,t,sections})=>{
    const age=now-t.received_at,item={title:v.alias,href:`${prefix}/devices/${v.device_id}/telemetry`};
    return [...(age>TELEMETRY_LATE_MS?[{...item,tone:'critical',status:'遅延',detail:`最終受信から${telemetryAgeText(age)}`}]:[]),
      ...telemetryFindings(sections??{}).map(({key,tone,value})=>({...item,tone,status:key,detail:FINDING_FLEET[key](value)}))];
  });
  const analytics=`${vitalStrip(vitalItems)}${stateSummary}<div class="grid-2">${trend}${versions}</div>${panel('telemetryで注意が必要な端末',attentionList(attention,'受信遅延・error・容量・job滞留・MCS・LLMの条件を超えた端末はありません。'),{id:'telemetry-attention',icon:'alert'})}`;
  return panel('テレメトリ集計',analytics+body,{id:'telemetry-summary',icon:'pulse'});
}
