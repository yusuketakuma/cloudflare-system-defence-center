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
const subset=(v,allowed,required)=>{check(v!==null&&typeof v==='object'&&!Array.isArray(v),'INVALID_FIELDS');const keys=Object.keys(v);check(keys.every(k=>allowed.includes(k))&&required.every(k=>keys.includes(k)),'INVALID_FIELDS');};
const pick=(v,keys)=>Object.fromEntries(keys.filter(k=>v[k]!==undefined).map(k=>[k,v[k]]));

const HARDWARE=['chip','model','memory_bytes','os_name','os_version','disk_total_bytes','disk_free_bytes'];
const validateHardware=s=>{
  subset(s,['schema_version',...HARDWARE],['schema_version']);
  check(s.schema_version==='sdc.telemetry.hardware.v1');
  check(s.chip===undefined||(text(s.chip,64)&&!/[\r\n]/.test(s.chip)));
  check(s.model===undefined||typeof s.model==='string'&&/^[A-Za-z0-9][A-Za-z0-9,(). -]{0,31}$/.test(s.model));
  for(const k of ['memory_bytes','disk_total_bytes','disk_free_bytes'])check(s[k]===undefined||int(s[k]));
  check(s.os_name===undefined||text(s.os_name,32));
  check(s.os_version===undefined||(text(s.os_version,64)&&!/[\r\n]/.test(s.os_version)));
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
// 送信側の無害化義務に対する多層防御。完全なPII検出ではないため契約でも禁止を明記する。
const PII=/[\w.+-]+@[\w-]+\.[\w.]+|\/(?:Users|home)\/|~\//;
const validateLogs=(s,now)=>{
  subset(s,['schema_version','window_seconds','dropped','entries'],['schema_version','window_seconds','entries']);
  check(s.schema_version==='sdc.telemetry.logs.v1'&&int(s.window_seconds)&&s.window_seconds>=1&&s.window_seconds<=86400);
  check(s.dropped===undefined||int(s.dropped));
  check(Array.isArray(s.entries)&&s.entries.length<=50);
  for(const e of s.entries){
    subset(e,['at','level','source','message'],['at','level','source']);
    check(int(e.at)&&e.at<=now+300000&&e.at>=now-8*86400000);
    check(LEVELS.includes(e.level)&&token(e.source));
    check(e.message===undefined||(text(e.message,512)&&!PII.test(e.message)));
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

// 新しい情報種別は、このregistryに独立validatorを1つ追加する。未知セクションを
// 黙って保存せず、中央更新で契約・validator・表示を同時にそろえる。
export const telemetryEnabled=env=>env.TELEMETRY_ENABLED!=='false';
const SECTIONS={hardware:validateHardware,operations:validateOperations,logs:validateLogs,mcs:validateMcs,errors:validateErrors,performance:validatePerformance,jobs:validateJobs,release:validateRelease};

export function validateTelemetryReport(b,now){
  exactFields(b,['schema_version','report_id','sequence','observed_at','sections']);
  check(b.schema_version==='sdc.device-telemetry.v1'&&uuid(b.report_id)&&int(b.sequence)&&b.sequence>=1);
  check(int(b.observed_at)&&b.observed_at<=now+300000&&b.observed_at>=now-8*86400000);
  check(b.sections!==null&&typeof b.sections==='object'&&!Array.isArray(b.sections));
  const names=Object.keys(b.sections);
  check(names.length>=1&&names.length<=8&&names.every(n=>SECTIONS[n]));
  const clean={};
  for(const n of names)clean[n]=SECTIONS[n](b.sections[n],now);
  check(new TextEncoder().encode(JSON.stringify(clean)).length<=16384,'TELEMETRY_TOO_LARGE');
  b.sections=clean;
  return b;
}

const DAILY_CAP=288,KEEP_PER_DEVICE=200,KEEP_MS=7*86400000;
export async function receiveTelemetry(b,env,s,repo,auth,id,now){
  if(!telemetryEnabled(env))throw new HttpError(403,'TELEMETRY_DISABLED');
  validateTelemetryReport(b,now);
  auth.allowed="d.state='active' AND c.status='active'";
  const resource='telemetry:'+auth.device;
  const previous=await repo.one(s.tenant,'SELECT body_hash FROM device_telemetry_reports WHERE tenant_id=? AND device_id=? AND report_id=?',[auth.device,b.report_id]);
  if(previous&&previous.body_hash!==auth.bodyHash)throw new HttpError(409,'TELEMETRY_CONFLICT');
  const guard=`NOT EXISTS(SELECT 1 FROM device_telemetry_reports WHERE tenant_id=? AND device_id=? AND report_id=? AND body_hash!=?)
    AND (EXISTS(SELECT 1 FROM device_telemetry_reports WHERE tenant_id=? AND device_id=? AND report_id=?) OR COALESCE((SELECT count FROM admission_usage WHERE tenant_id=? AND resource=? AND bucket=date($NOW/1000,'unixepoch')),0)<${DAILY_CAP})`;
  await repo.commit(s.tenant,id,now,'stored',guard,[s.tenant,auth.device,b.report_id,auth.bodyHash,s.tenant,auth.device,b.report_id,s.tenant,resource],[
    [`INSERT INTO device_telemetry_reports(tenant_id,device_id,report_id,sequence,observed_at,received_at,body_hash,sections) SELECT ?,?,?,?,?,$TIME,?,? WHERE $COMMIT ON CONFLICT DO NOTHING`,[s.tenant,auth.device,b.report_id,b.sequence,b.observed_at,auth.bodyHash,JSON.stringify(b.sections)]],
    ["INSERT INTO admission_usage(tenant_id,resource,bucket,count) SELECT ?,?,date($TIME/1000,'unixepoch'),1 WHERE $COMMIT ON CONFLICT(tenant_id,resource,bucket) DO UPDATE SET count=count+1",[s.tenant,resource]],
    [`DELETE FROM device_telemetry_reports WHERE tenant_id=? AND device_id=? AND (received_at<? OR report_id NOT IN (SELECT t2.report_id FROM device_telemetry_reports t2 WHERE t2.tenant_id=device_telemetry_reports.tenant_id AND t2.device_id=device_telemetry_reports.device_id ORDER BY t2.received_at DESC,t2.report_id DESC LIMIT ${KEEP_PER_DEVICE})) AND $COMMIT`,[s.tenant,auth.device,now-KEEP_MS]],
  ],{auth,globalOnly:true});
  return {code:previous?'duplicate':'accepted',report_id:b.report_id,sections:Object.keys(b.sections)};
}

export async function telemetryView(s,repo,device){
  const rows=await repo.rows(s.tenant,'SELECT report_id,sequence,observed_at,received_at,sections FROM device_telemetry_reports WHERE tenant_id=? AND device_id=? ORDER BY received_at DESC,report_id DESC LIMIT 20',[device]);
  const reports=rows.map(r=>({report_id:r.report_id,sequence:r.sequence,observed_at:r.observed_at,received_at:r.received_at,sections:JSON.parse(r.sections)}));
  return {latest:reports[0]??null,reports};
}
