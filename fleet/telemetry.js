import { HttpError, exactFields } from '../src/security.js';
import { uuid } from './crypto.js';

// sdc.device-telemetry.v1: 端末が送信を許可した固定項目だけを受け取る。
// sections は名前→自己完結schema_version付きobjectのmapで、collector/validatorは
// セクションごとのモジュール(SUBSET validators)として追加する。未知のセクション名・
// 項目は拒否し、保存するのは検証済みのallowlist項目だけ。
const check=(ok,code='INVALID_TELEMETRY')=>{if(!ok)throw new HttpError(400,code);};
const int=v=>Number.isSafeInteger(v)&&v>=0;
const token=v=>typeof v==='string'&&/^[a-z0-9][a-z0-9_.-]{0,63}$/.test(v);
const text=(v,max)=>typeof v==='string'&&v.length>=1&&v.length<=max;
// 送信側の無害化義務に対する多層防御。完全なPII検出ではないため契約でも禁止を明記する。
// 自由文を受ける全項目へ同じ検査を通し、項目ごとに別の緩い規則を持たせない。
const PII=/[\w.+-]+@[\w-]+\.[\w.]+|[a-z][a-z0-9+.-]*:\/\/|\/(?:Users|home|Volumes|private|var|etc|tmp|opt|Library|Applications)\/|~\/|\b[a-z]:\\|\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b/i;
const freeText=(v,max)=>text(v,max)&&!PII.test(v);
const freeLine=(v,max)=>freeText(v,max)&&!/[\x00-\x1f\x7f]/.test(v);
const subset=(v,allowed,required)=>{check(v!==null&&typeof v==='object'&&!Array.isArray(v),'INVALID_FIELDS');const keys=Object.keys(v);check(keys.every(k=>allowed.includes(k))&&required.every(k=>keys.includes(k)),'INVALID_FIELDS');};
const pick=(v,keys)=>Object.fromEntries(keys.filter(k=>v[k]!==undefined).map(k=>[k,v[k]]));

const HARDWARE=['chip','model','memory_bytes','os_name','os_version','disk_total_bytes','disk_free_bytes'];
const validateHardware=s=>{
  subset(s,['schema_version',...HARDWARE],['schema_version']);
  check(s.schema_version==='sdc.telemetry.hardware.v1');
  check(s.chip===undefined||freeLine(s.chip,64));
  check(s.model===undefined||typeof s.model==='string'&&/^[A-Za-z0-9][A-Za-z0-9,(). -]{0,31}$/.test(s.model));
  for(const k of ['memory_bytes','disk_total_bytes','disk_free_bytes'])check(s[k]===undefined||int(s[k]));
  check(s.os_name===undefined||freeLine(s.os_name,32));
  check(s.os_version===undefined||freeLine(s.os_version,64));
  check(HARDWARE.some(k=>s[k]!==undefined));
  return pick(s,['schema_version',...HARDWARE]);
};
const validateOperations=s=>{
  subset(s,['schema_version','uptime_seconds','boot_id','services'],['schema_version']);
  check(s.schema_version==='sdc.telemetry.operations.v1');
  check(s.uptime_seconds===undefined||int(s.uptime_seconds));
  check(s.boot_id===undefined||typeof s.boot_id==='string'&&/^[0-9a-zA-Z][0-9a-zA-Z-]{0,63}$/.test(s.boot_id));
  if(s.services!==undefined){
    check(Array.isArray(s.services)&&s.services.length<=16);
    for(const v of s.services){exactFields(v,['name','state']);check(token(v.name)&&token(v.state));}
  }
  check(['uptime_seconds','boot_id','services'].some(k=>s[k]!==undefined));
  return pick(s,['schema_version','uptime_seconds','boot_id','services']);
};
const LEVELS=['debug','info','notice','warning','error','critical'];
const validateLogs=(s,now)=>{
  subset(s,['schema_version','window_seconds','dropped','entries'],['schema_version','window_seconds','entries']);
  check(s.schema_version==='sdc.telemetry.logs.v1'&&int(s.window_seconds)&&s.window_seconds>=1&&s.window_seconds<=86400);
  check(s.dropped===undefined||int(s.dropped));
  check(Array.isArray(s.entries)&&s.entries.length<=50);
  for(const e of s.entries){
    subset(e,['at','level','source','message'],['at','level','source']);
    check(int(e.at)&&e.at<=now+300000&&e.at>=now-8*86400000);
    check(LEVELS.includes(e.level)&&token(e.source));
    check(e.message===undefined||freeText(e.message,512));
  }
  return pick(s,['schema_version','window_seconds','dropped','entries']);
};
const validateMcs=s=>{
  subset(s,['schema_version','health_overall','run_status','state_reasons','backup_state','last_ok_age_seconds'],['schema_version']);
  check(s.schema_version==='sdc.telemetry.mcs.v1');
  check(s.health_overall===undefined||['ok','degraded','failed','unknown'].includes(s.health_overall));
  check(s.run_status===undefined||['ok','partial','failed','session_expired','unknown'].includes(s.run_status));
  if(s.state_reasons!==undefined){
    check(Array.isArray(s.state_reasons)&&s.state_reasons.length<=16);
    for(const reason of s.state_reasons)check(token(reason));
  }
  check(s.backup_state===undefined||token(s.backup_state));
  check(s.last_ok_age_seconds===undefined||int(s.last_ok_age_seconds));
  check(['health_overall','run_status','state_reasons','backup_state','last_ok_age_seconds'].some(k=>s[k]!==undefined));
  return pick(s,['schema_version','health_overall','run_status','state_reasons','backup_state','last_ok_age_seconds']);
};

const validateErrors=s=>{
  subset(s,['schema_version','window_seconds','total','by_source','truncated'],['schema_version','window_seconds','total','by_source','truncated']);
  check(s.schema_version==='sdc.telemetry.errors.v1'&&int(s.window_seconds)&&s.window_seconds>=1&&s.window_seconds<=86400);
  check(int(s.total)&&int(s.truncated));
  check(Array.isArray(s.by_source)&&s.by_source.length<=16);
  let counted=0;
  for(const item of s.by_source){exactFields(item,['source','count']);check(token(item.source)&&int(item.count));counted+=item.count;}
  check(counted<=s.total);
  return pick(s,['schema_version','window_seconds','total','by_source','truncated']);
};
const PERFORMANCE=['disk_free_mb','ledger_bytes','ledger_free_bytes','ledger_wal_bytes','snapshot_age_s','manual_backup_bytes'];
const validatePerformance=s=>{
  subset(s,['schema_version',...PERFORMANCE],['schema_version']);
  check(s.schema_version==='sdc.telemetry.performance.v1');
  for(const k of PERFORMANCE)check(s[k]===undefined||int(s[k]));
  check(PERFORMANCE.some(k=>s[k]!==undefined));
  return pick(s,['schema_version',...PERFORMANCE]);
};
const JOBS=['semantic_pending','semantic_oldest_age_seconds','extract_qc_pending','extract_qc_oldest_age_seconds','notification_pending_cards','notification_oldest_pending_age_seconds','notification_queued_renders','notification_unknown_renders','notification_unsettled_attempts'];
const validateJobs=s=>{
  subset(s,['schema_version',...JOBS],['schema_version']);
  check(s.schema_version==='sdc.telemetry.jobs.v1');
  for(const k of JOBS)check(s[k]===undefined||int(s[k]));
  check(JOBS.some(k=>s[k]!==undefined));
  return pick(s,['schema_version',...JOBS]);
};
const RELEASE=['installed_commit','loaded_commit','python_version','macos_version'];
const validateRelease=s=>{
  subset(s,['schema_version',...RELEASE,'runtime_mode'],['schema_version']);
  check(s.schema_version==='sdc.telemetry.release.v1');
  for(const k of RELEASE)check(s[k]===undefined||token(s[k]));
  check(s.runtime_mode===undefined||['hermes','standalone'].includes(s.runtime_mode));
  check([...RELEASE,'runtime_mode'].some(k=>s[k]!==undefined));
  return pick(s,['schema_version',...RELEASE,'runtime_mode']);
};
// 負荷・swapは整数とは限らないので、有限の非負numberを別helperで受ける
const num=v=>typeof v==='number'&&Number.isFinite(v)&&v>=0;
const HOST_INT=['cpu_count','mem_total_bytes','mem_free_pct'];
const HOST_NUM=['load1','load5','load15','swap_used_mb','swap_total_mb'];
const validateHost=s=>{
  subset(s,['schema_version',...HOST_INT,...HOST_NUM],['schema_version']);
  check(s.schema_version==='sdc.telemetry.host.v1');
  for(const k of HOST_INT)check(s[k]===undefined||int(s[k]));
  check(s.cpu_count===undefined||s.cpu_count>=1);
  check(s.mem_free_pct===undefined||s.mem_free_pct<=100);
  for(const k of HOST_NUM)check(s[k]===undefined||num(s[k]));
  check([...HOST_INT,...HOST_NUM].some(k=>s[k]!==undefined));
  return pick(s,['schema_version',...HOST_INT,...HOST_NUM]);
};
const LLM=['health','slots_total','slots_busy','down_for_seconds'];
const validateLlm=s=>{
  subset(s,['schema_version',...LLM],['schema_version']);
  check(s.schema_version==='sdc.telemetry.llm.v1');
  check(s.health===undefined||token(s.health));
  for(const k of ['slots_total','slots_busy','down_for_seconds'])check(s[k]===undefined||int(s[k]));
  if(s.slots_total!==undefined&&s.slots_busy!==undefined)check(s.slots_busy<=s.slots_total);
  check(LLM.some(k=>s[k]!==undefined));
  return pick(s,['schema_version',...LLM]);
};
const EXTRACTION=['current','eligible','poison_gated'];
const validateExtraction=s=>{
  subset(s,['schema_version',...EXTRACTION],['schema_version']);
  check(s.schema_version==='sdc.telemetry.extraction.v1');
  for(const k of EXTRACTION)check(s[k]===undefined||int(s[k]));
  check(EXTRACTION.some(k=>s[k]!==undefined));
  return pick(s,['schema_version',...EXTRACTION]);
};

// 新しい情報種別は、このregistryに独立validatorを1つ追加する。未知セクションを
// 黙って保存せず、中央更新で契約・validator・表示を同時にそろえる。名前は送信側の値なので、
// `constructor` などの継承プロパティをvalidatorとして引かないよう自身のキーだけを照合する。
export const telemetryEnabled=env=>env.TELEMETRY_ENABLED!=='false';

const METRIC_FIELDS=[
 ['errors_total',s=>s.errors?.total],
 ['error_sources',s=>s.errors?.by_source?JSON.stringify(s.errors.by_source):null],
 ['disk_free_mb',s=>s.performance?.disk_free_mb],
 ['ledger_bytes',s=>s.performance?.ledger_bytes],
 ['ledger_free_bytes',s=>s.performance?.ledger_free_bytes],
 ['ledger_wal_bytes',s=>s.performance?.ledger_wal_bytes],
 ['snapshot_age_s',s=>s.performance?.snapshot_age_s],
 ['manual_backup_bytes',s=>s.performance?.manual_backup_bytes],
 ['semantic_pending',s=>s.jobs?.semantic_pending],
 ['semantic_oldest_age_seconds',s=>s.jobs?.semantic_oldest_age_seconds],
 ['extract_qc_pending',s=>s.jobs?.extract_qc_pending],
 ['extract_qc_oldest_age_seconds',s=>s.jobs?.extract_qc_oldest_age_seconds],
 ['notification_pending_cards',s=>s.jobs?.notification_pending_cards],
 ['notification_oldest_pending_age_seconds',s=>s.jobs?.notification_oldest_pending_age_seconds],
 ['notification_queued_renders',s=>s.jobs?.notification_queued_renders],
 ['notification_unknown_renders',s=>s.jobs?.notification_unknown_renders],
 ['notification_unsettled_attempts',s=>s.jobs?.notification_unsettled_attempts],
 ['runtime_mode',s=>s.release?.runtime_mode],
 ['installed_commit',s=>s.release?.installed_commit],
 ['loaded_commit',s=>s.release?.loaded_commit],
 ['python_version',s=>s.release?.python_version],
 ['macos_version',s=>s.release?.macos_version],
 ['health_overall',s=>s.mcs?.health_overall],
 ['run_status',s=>s.mcs?.run_status],
 ['backup_state',s=>s.mcs?.backup_state],
 ['last_ok_age_seconds',s=>s.mcs?.last_ok_age_seconds],
];
export function telemetryMetricValues(b) {
  const sections=b.sections??{};
  return [b.sequence,Math.floor(b.observed_at/3600000)*3600000,b.observed_at,...METRIC_FIELDS.map(([,read])=>read(sections)??null)];
}
const METRIC_COLUMNS=['sequence','bucket_start','observed_at','received_at',...METRIC_FIELDS.map(([name])=>name)];
const insertMetrics=`INSERT INTO device_telemetry_metrics(tenant_id,device_id,report_id,${METRIC_COLUMNS.join(',')})
  SELECT ?,?,?,?,?,?,$TIME${',?'.repeat(METRIC_FIELDS.length)} WHERE $COMMIT ON CONFLICT DO NOTHING`;
const SECTIONS={hardware:validateHardware,operations:validateOperations,host:validateHost,logs:validateLogs,mcs:validateMcs,llm:validateLlm,errors:validateErrors,performance:validatePerformance,jobs:validateJobs,extraction:validateExtraction,release:validateRelease};

export function validateTelemetryReport(b,now){
  exactFields(b,['schema_version','report_id','sequence','observed_at','sections']);
  check(b.schema_version==='sdc.device-telemetry.v1'&&uuid(b.report_id)&&int(b.sequence)&&b.sequence>=1);
  check(int(b.observed_at)&&b.observed_at<=now+300000&&b.observed_at>=now-8*86400000);
  check(b.sections!==null&&typeof b.sections==='object'&&!Array.isArray(b.sections));
  const names=Object.keys(b.sections);
  check(names.length>=1&&names.length<=11&&names.every(n=>Object.hasOwn(SECTIONS,n)));
  const clean={};
  for(const n of names)clean[n]=SECTIONS[n](b.sections[n],now);
  check(new TextEncoder().encode(JSON.stringify(clean)).length<=16384,'TELEMETRY_TOO_LARGE');
  b.sections=clean;
  return b;
}

// 新規reportの枠と、再送を含む全要求の枠を分ける。保存済みreportの再送は新規枠を使わないが、
// 再送だけを繰り返してもD1書込みと共通global受付枠を際限なく消費できないよう全要求にも上限を置く。
const DAILY_CAP=288,REQUEST_CAP=4*DAILY_CAP,KEEP_PER_DEVICE=200,KEEP_MS=7*86400000;
const used="COALESCE((SELECT count FROM admission_usage WHERE tenant_id=? AND resource=? AND bucket=date($NOW/1000,'unixepoch')),0)";
const stored='EXISTS(SELECT 1 FROM device_telemetry_reports WHERE tenant_id=? AND device_id=? AND report_id=?)';
const increment=(condition='')=>`INSERT INTO admission_usage(tenant_id,resource,bucket,count) SELECT ?,?,date($TIME/1000,'unixepoch'),1 WHERE $COMMIT${condition} ON CONFLICT(tenant_id,resource,bucket) DO UPDATE SET count=count+1`;
export async function receiveTelemetry(b,env,s,repo,auth,id,now){
  if(!telemetryEnabled(env))throw new HttpError(403,'TELEMETRY_DISABLED');
  validateTelemetryReport(b,now);
  auth.allowed="d.state='active' AND c.status='active'";
  const resource='telemetry:'+auth.device,requestResource='telemetry-request:'+auth.device,key=[s.tenant,auth.device,b.report_id];
  const previous=await repo.one(s.tenant,'SELECT body_hash FROM device_telemetry_reports WHERE tenant_id=? AND device_id=? AND report_id=?',[auth.device,b.report_id]);
  if(previous&&previous.body_hash!==auth.bodyHash)throw new HttpError(409,'TELEMETRY_CONFLICT');
  const guard=`NOT EXISTS(SELECT 1 FROM device_telemetry_reports WHERE tenant_id=? AND device_id=? AND report_id=? AND body_hash!=?)
    AND ${used}<${REQUEST_CAP} AND (${stored} OR ${used}<${DAILY_CAP})`;
  await repo.commit(s.tenant,id,now,'stored',guard,[...key,auth.bodyHash,s.tenant,requestResource,...key,s.tenant,resource],[
    // 新規枠は本文のINSERTより先に、まだ保存されていないreportのときだけ数える。
    [increment(` AND NOT ${stored}`),[s.tenant,resource,...key]],
    [`INSERT INTO device_telemetry_activity(tenant_id,device_id,first_received_at,last_received_at,last_report_id) SELECT ?,?,unixepoch()*1000,unixepoch()*1000,? WHERE $COMMIT
      AND NOT EXISTS(SELECT 1 FROM device_telemetry_reports WHERE tenant_id=? AND device_id=? AND report_id=?)
      ON CONFLICT(tenant_id,device_id) DO UPDATE SET last_received_at=unixepoch()*1000,last_report_id=excluded.last_report_id`,[...key,...key]],
    [`INSERT INTO device_telemetry_reports(tenant_id,device_id,report_id,sequence,observed_at,received_at,body_hash,sections) SELECT ?,?,?,?,?,$TIME,?,? WHERE $COMMIT ON CONFLICT DO NOTHING`,[...key,b.sequence,b.observed_at,auth.bodyHash,JSON.stringify(b.sections)]],
    [insertMetrics,[...key,...telemetryMetricValues(b)]],
    [increment(),[s.tenant,requestResource]],
    [`DELETE FROM device_telemetry_reports WHERE tenant_id=? AND device_id=? AND (received_at<? OR report_id NOT IN (SELECT t2.report_id FROM device_telemetry_reports t2 WHERE t2.tenant_id=device_telemetry_reports.tenant_id AND t2.device_id=device_telemetry_reports.device_id ORDER BY t2.received_at DESC,t2.report_id DESC LIMIT ${KEEP_PER_DEVICE})) AND $COMMIT`,[s.tenant,auth.device,now-KEEP_MS]],
  ],{auth,globalOnly:true});
  return {code:previous?'duplicate':'accepted',report_id:b.report_id,sections:Object.keys(b.sections)};
}

export async function telemetryView(s,repo,device){
  const rows=await repo.rows(s.tenant,'SELECT report_id,sequence,observed_at,received_at,sections FROM device_telemetry_reports WHERE tenant_id=? AND device_id=? ORDER BY received_at DESC,report_id DESC LIMIT 20',[device]);
  const reports=rows.map(r=>({report_id:r.report_id,sequence:r.sequence,observed_at:r.observed_at,received_at:r.received_at,sections:JSON.parse(r.sections)}));
  // 本文は7日で消えるが受信記録は残る。途絶と未受信を分けるために使う。
  const activity=await repo.one(s.tenant,'SELECT last_received_at FROM device_telemetry_activity WHERE tenant_id=? AND device_id=?',[device]);
  return {latest:reports[0]??null,reports,lastReceivedAt:reports[0]?.received_at??activity?.last_received_at??null};
}

/** 全端末集計の読取り。端末ごとの最新report（本文が保持期限で消えた端末は最終受信時刻だけ）と、直近24時間のerror負荷。readGuard（顧客scopeの閲覧条件。alias d の devices）はすべてのSELECTに含める。 */
export async function telemetryFleetView(s,repo,devices,now,readGuard=null){
  const latest=new Map();if(!devices.length)return {latest,hourly:[]};
  const permitted=readGuard?` AND (${readGuard.sql})`:'',args=readGuard?.args??[];
  const rows=await repo.rows(s.tenant,`SELECT t.device_id,t.received_at,t.report_id,t.sections FROM device_telemetry_reports t
    JOIN devices d ON d.tenant_id=t.tenant_id AND d.device_id=t.device_id
    JOIN (SELECT device_id,MAX(received_at) AS latest FROM device_telemetry_reports WHERE tenant_id=? GROUP BY device_id) x
      ON x.device_id=t.device_id AND x.latest=t.received_at WHERE t.tenant_id=?${permitted}`,[s.tenant,...args]);
  for(const row of rows) {
    const current=latest.get(row.device_id);
    if(current&&(current.received_at>row.received_at||current.received_at===row.received_at&&current.report_id>row.report_id))continue;
    try{latest.set(row.device_id,{...row,sections:JSON.parse(row.sections)});}catch{}
  }
  for(const row of await repo.rows(s.tenant,`SELECT a.device_id,a.last_received_at FROM device_telemetry_activity a
    JOIN devices d ON d.tenant_id=a.tenant_id AND d.device_id=a.device_id WHERE a.tenant_id=?${permitted}`,args))
    if(!latest.has(row.device_id))latest.set(row.device_id,{device_id:row.device_id,received_at:row.last_received_at,sections:null});
  // 優先reportは同じ1時間窓を重複して報告し得るため、端末×時間では最大値を取ってからfleet合計する。
  // これは実イベント数の厳密な再構築ではなく、重複送信で膨らまない負荷指標である。
  const hourly=await repo.rows(s.tenant,`SELECT bucket_start,SUM(max_errors) AS total FROM (
      SELECT m.device_id,m.bucket_start,MAX(m.errors_total) AS max_errors FROM device_telemetry_metrics m
      JOIN devices d ON d.tenant_id=m.tenant_id AND d.device_id=m.device_id
      WHERE m.tenant_id=? AND m.bucket_start>=?${permitted}
      GROUP BY m.device_id,m.bucket_start
    ) GROUP BY bucket_start ORDER BY bucket_start`,[now-24*3600000,...args]);
  return {latest,hourly};
}
