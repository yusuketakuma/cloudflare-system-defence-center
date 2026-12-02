import { HttpError, exactFields, digest, strictJSON } from '../src/security.js';
import { uuid } from './crypto.js';
import { adminScopeGuard, tenantRealmGuard } from './tenancy.js';

export const NOTIFICATION_CONSENT='sdc-notification-v1';
// 配送契約 code は finding由来の FINDING_STATE_CHANGED に加えて、基盤イベント
// (rollout自動停止/滞留・端末オフライン)を同じoutbox・policy・consent経路で送る。
export const NOTICE_CODES=['FINDING_STATE_CHANGED','ROLLOUT_AUTO_PAUSED','ROLLOUT_BLOCKED','DEVICE_OFFLINE','TELEMETRY_ERRORS','TELEMETRY_DISK_LOW','TELEMETRY_JOBS_STALLED','TELEMETRY_MISSING'];
const HOUR=3600000, NOW='(unixepoch()*1000)';
const ref=v=>typeof v==='string'&&/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/.test(v);
const hex=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const check=(ok,status=400,code='INVALID_NOTIFICATION')=>{if(!ok)throw new HttpError(status,code);};
const one=(repo,sql,args=[])=>repo.db.prepare(sql).bind(...args).first();
const rows=async(repo,sql,args=[]) => (await repo.db.prepare(sql).bind(...args).all()).results;
const audit=(s,row,result)=>[
  "INSERT INTO audit_events(tenant_id,audit_id,actor_kind,actor_id,action,resource_id,epoch,result,created_at) SELECT ?,?,'system','notifications','NOTIFICATION_STATUS',?,?,?,$TIME WHERE $COMMIT",
  [s.tenant,crypto.randomUUID(),row.notice_id,row.policy_epoch,result],
];

// A policy records a prior approval, not a reusable JWT. Every scheduled admission
// checks the actor's current membership, scoped grant, consent and registered target.
function currentPolicy(env,s) {
  let realm;
  try {realm=tenantRealmGuard(env,s);} catch {return {sql:'0',args:[]};}
  return {sql:`p.tenant_id=? AND p.installation_id=? AND p.environment=? AND p.enabled=1
    AND p.consent_revision=? AND p.realm_epoch=? AND (${realm.sql})
    AND EXISTS(SELECT 1 FROM devices d JOIN tenant_contracts c ON c.tenant_id=d.tenant_id
      JOIN notification_targets t ON t.tenant_id=d.tenant_id AND t.target_id=p.target_id
      JOIN admin_memberships m ON m.tenant_id=d.tenant_id AND m.issuer=p.actor_issuer AND m.subject=p.actor_subject
      JOIN admin_scope_grants g ON g.tenant_id=m.tenant_id AND g.issuer=m.issuer AND g.subject=m.subject
      WHERE d.tenant_id=p.tenant_id AND d.device_id=p.device_id AND d.installation_id=p.installation_id AND d.environment=p.environment
      AND d.state='active' AND d.policy_epoch=p.device_epoch AND c.policy_epoch=p.policy_epoch
      AND c.state='active' AND c.consented_at<=${NOW} AND c.consent_expires_at>${NOW}
      AND t.installation_id=p.installation_id AND t.environment=p.environment AND (t.device_id IS NULL OR t.device_id=p.device_id)
      AND t.enabled=1 AND t.notification_ref=p.notification_ref AND t.notification_ref=c.notification_ref AND t.alternate_ref=p.alternate_ref
      AND m.active=1 AND m.role='tenant_admin' AND g.permission='notification.send'
      AND g.installation_id=p.installation_id AND g.environment=p.environment AND g.policy_epoch=c.policy_epoch AND g.realm_epoch=p.realm_epoch
      AND g.revoked_at IS NULL AND g.not_before<=${NOW} AND g.expires_at>${NOW}
      AND (g.scope_kind='installation' OR g.scope_kind='device' AND g.device_id=p.device_id))`,
  args:[s.tenant,s.installation,s.environment,NOTIFICATION_CONSENT,env.REALM_EPOCH??null,...realm.args]};
}
const policyExists=(g,row)=>({sql:`EXISTS(SELECT 1 FROM notification_policies p WHERE (${g.sql}) AND p.device_id=? AND p.revision=?)`,args:[...g.args,row.device_id,row.policy_revision??row.revision]});

export async function setNotificationPolicy(body,env,s,repo,admin,id,now) {
  exactFields(body,['device_id','target_id','enabled','consent_revision']);
  check(uuid(body.device_id)&&ref(body.target_id)&&typeof body.enabled==='boolean'&&body.consent_revision===NOTIFICATION_CONSENT);
  repo.tenant(s.tenant);
  check(s.tenant!=='self'&&Number.isSafeInteger(admin?.csrfExpiresAt),403,'SCOPE_DENIED');
  const authorization=adminScopeGuard(env,s,admin,{permission:'notification.send',device:body.device_id});
  const source=`d.tenant_id=? AND d.device_id=? AND d.installation_id=? AND d.environment=? AND d.state='active'
    AND c.state='active' AND t.target_id=? AND t.installation_id=d.installation_id AND t.environment=d.environment
    AND (t.device_id IS NULL OR t.device_id=d.device_id) AND (?=0 OR t.enabled=1) AND t.notification_ref=c.notification_ref`;
  const args=[s.tenant,body.device_id,s.installation,s.environment,body.target_id,Number(body.enabled)];
  const from='devices d JOIN tenant_contracts c ON c.tenant_id=d.tenant_id JOIN notification_targets t ON t.tenant_id=d.tenant_id';
  const target=await one(repo,`SELECT d.policy_epoch AS device_epoch,c.policy_epoch,t.notification_ref,t.alternate_ref FROM ${from} WHERE ${source} AND (${authorization.sql})`,[...args,...authorization.args]);
  check(target&&ref(target.notification_ref)&&ref(target.alternate_ref),403,'SCOPE_DENIED');
  const guard=`EXISTS(SELECT 1 FROM ${from} WHERE ${source} AND d.policy_epoch=? AND c.policy_epoch=? AND t.notification_ref=? AND t.alternate_ref=?)`;
  await repo.commit(s.tenant,id,now,'notification_policy_saved',guard,[...args,target.device_epoch,target.policy_epoch,target.notification_ref,target.alternate_ref],[
    [`INSERT INTO notification_policies(tenant_id,device_id,target_id,installation_id,environment,actor_issuer,actor_subject,policy_epoch,device_epoch,realm_epoch,revision,consent_revision,notification_ref,alternate_ref,enabled,created_at,updated_at)
      SELECT ?,?,?,?,?,?,?,?,?,?,1,?,?,?,?, $TIME,$TIME WHERE $COMMIT
      ON CONFLICT(tenant_id,device_id) DO UPDATE SET target_id=excluded.target_id,actor_issuer=excluded.actor_issuer,actor_subject=excluded.actor_subject,
      policy_epoch=excluded.policy_epoch,device_epoch=excluded.device_epoch,realm_epoch=excluded.realm_epoch,revision=notification_policies.revision+1,
      consent_revision=excluded.consent_revision,notification_ref=excluded.notification_ref,alternate_ref=excluded.alternate_ref,enabled=excluded.enabled,
      scan_cursor='',scanned_at=0,updated_at=$TIME`,[s.tenant,body.device_id,body.target_id,s.installation,s.environment,admin.issuer,admin.subject,target.policy_epoch,target.device_epoch,env.REALM_EPOCH,NOTIFICATION_CONSENT,target.notification_ref,target.alternate_ref,Number(body.enabled)]],
    ["UPDATE notification_outbox SET state='canceled',retryable=0,last_code='DELIVERY_CANCELED',updated_at=$TIME WHERE tenant_id=? AND device_id=? AND (state='pending' OR state='failed' AND retryable=1) AND $COMMIT",[s.tenant,body.device_id]],
  ],{admin:{...admin,guard:authorization},audit:{action:body.enabled?'NOTIFICATION_ALLOWED':'NOTIFICATION_STOPPED',resource:body.device_id}});
  return {status:200,data:{code:'notification_policy_saved'}};
}

const allowed={resolution:['open','mitigated','fixed_verified','accepted_risk','withdrawn'],version_match:['affected','candidate','not_affected','unknown'],
  exposure:['reachable','not_reachable','unknown'],intel_health:['fresh','stale','partial','unavailable'],kev_health:['fresh','stale','partial','unavailable'],
  kind:['vulnerability','missing','unlocked','version_mismatch']};
function normalized(value) {
  check(value&&typeof value==='object'&&!Array.isArray(value));
  const state={resolution:value.resolution,version_match:value.version_match,exposure:value.exposure,intel_health:value.intel_health,
    kev_health:value.kev_health??'unavailable',known_exploited:value.known_exploited??null,kind:value.kind??'vulnerability'};
  for(const key of Object.keys(allowed))check(allowed[key].includes(state[key]));
  check(state.known_exploited===null||typeof state.known_exploited==='boolean');
  return state;
}
async function findingState(raw) {
  check(typeof raw==='string'&&new TextEncoder().encode(raw).length<=16384);
  const state=normalized(strictJSON(raw));
  return {state,generation:await digest(JSON.stringify(state))};
}
const bindings=['notice_id','payload_hash','tenant','device_id','installation','environment','target_id'];
const binding=row=>({notice_id:row.notice_id,payload_hash:row.payload_hash,tenant:row.tenant_id,device_id:row.device_id,installation:row.installation_id,environment:row.environment,target_id:row.target_id});
async function notice(row) {
  check(uuid(row.notice_id)&&hex(row.finding_id)&&hex(row.state_generation)&&ref(row.target_id));
  check(typeof row.payload==='string'&&new TextEncoder().encode(row.payload).length<=16384&&await digest(row.payload)===row.payload_hash);
  const n=strictJSON(row.payload);
  exactFields(n,['schema_version','notice_id','tenant','installation','environment','device_id','target_id','finding_id','state_generation','code','state','created_at',
    ...(Object.hasOwn(n,'detail')?['detail']:[])]);
  check(n.schema_version==='sdc.notification.v1'&&NOTICE_CODES.includes(n.code)&&Number.isSafeInteger(n.created_at)&&n.created_at===row.created_at);
  check(!Object.hasOwn(n,'detail')||typeof n.detail==='string'&&new TextEncoder().encode(n.detail).length<=512);
  for(const [key,value] of Object.entries({...binding(row),finding_id:row.finding_id,state_generation:row.state_generation}))if(key!=='payload_hash')check(n[key]===value);
  exactFields(n.state,[...Object.keys(allowed),'known_exploited']);
  check(await digest(JSON.stringify(normalized(n.state)))===row.state_generation);
  return n;
}
const capable=n=>['tenantScoped','stableReceipts','inspectable'].every(k=>n?.capabilities?.[k]===true)&&typeof n.dispatch==='function'&&typeof n.inspect==='function';
function response(value,request) {
  try {
    exactFields(value,[...bindings,'status','receipt_id','no_delivery','retryable'].filter(k=>Object.hasOwn(value??{},k)));
    check(bindings.every(k=>value[k]===request[k])&&ref(value.receipt_id));
    if(value.status==='accepted'&&!Object.hasOwn(value,'no_delivery')&&!Object.hasOwn(value,'retryable'))return {state:'accepted',receipt:value.receipt_id,retryable:false};
    if(value.status==='rejected'&&value.no_delivery===true&&typeof value.retryable==='boolean')return {state:'failed',receipt:value.receipt_id,retryable:value.retryable};
  } catch { /* Only the fixed response projection is persisted. */ }
  return {state:'unknown',receipt:null,retryable:false};
}
async function boundedCall(adapter,method,request) {
  const controller=new AbortController();let timer;
  try {return await Promise.race([Promise.resolve().then(()=>adapter[method](request,{signal:controller.signal})),new Promise((_,reject)=>{timer=setTimeout(()=>{controller.abort();reject(new Error('NOTIFICATION_TIMEOUT'));},10000);})]);}
  finally {clearTimeout(timer);}
}
const quota=`EXISTS(SELECT 1 FROM global_request_limits l WHERE singleton=1 AND
  COALESCE((SELECT count FROM global_admission_usage WHERE bucket=date(${NOW}/1000,'unixepoch')),0)<l.day_limit AND
  COALESCE((SELECT count FROM global_admission_usage WHERE bucket=strftime('%Y-%m',${NOW}/1000,'unixepoch')),0)<l.month_limit)`;
const quotaWrites=()=>["date($TIME/1000,'unixepoch')","strftime('%Y-%m',$TIME/1000,'unixepoch')"].map(bucket=>[
  `INSERT INTO global_admission_usage(bucket,count) SELECT ${bucket},1 WHERE $COMMIT ON CONFLICT(bucket) DO UPDATE SET count=count+1`,[]]);
const rowGuard=(s,row)=>({sql:'EXISTS(SELECT 1 FROM notification_outbox WHERE tenant_id=? AND notice_id=? AND device_id=? AND installation_id=? AND environment=? AND payload_hash=? AND state=? AND attempts=? AND inspections=?)',
  args:[s.tenant,row.notice_id,row.device_id,s.installation,s.environment,row.payload_hash,row.state,row.attempts,row.inspections]});
const receiptRealm=(env,row)=>({sql:'?=? AND EXISTS(SELECT 1 FROM realm_settings WHERE realm_id=1 AND initialized=1 AND quarantine=0 AND realm_epoch=?)',args:[row.realm_epoch,env.REALM_EPOCH??null,env.REALM_EPOCH??null]});
async function mutate(repo,s,row,code,changes,params=[],extra={sql:'1=1',args:[]},{budget=false}={}) {
  const g=rowGuard(s,row);
  return repo.commit(s.tenant,crypto.randomUUID(),repo.now(),code,`(${g.sql}) AND (${extra.sql})${budget?` AND (${quota})`:''}`,[...g.args,...extra.args],[
    [`UPDATE notification_outbox SET ${changes},updated_at=$TIME,checked_at=MAX($TIME,checked_at+1) WHERE tenant_id=? AND notice_id=? AND $COMMIT`,[...params,s.tenant,row.notice_id]],
    ...(budget?quotaWrites():[]),audit(s,row,code),
  ]);
}
const summary=()=>({code:'notifications_complete',scanned:0,queued:0,accepted:0,failed:0,unknown:0,canceled:0,unavailable:0,conflicts:0});

async function enqueue(env,s,repo,g,result) {
  const p=await one(repo,`SELECT p.* FROM notification_policies p WHERE (${g.sql}) ORDER BY p.scanned_at,p.device_id LIMIT 1`,g.args);
  if(!p)return;
  const current=policyExists(g,p);
  const page=await rows(repo,`SELECT f.* FROM vulnerability_findings f WHERE f.tenant_id=? AND f.device_id=? AND f.finding_id>?
    AND length(f.finding_id)=64 AND f.finding_id NOT GLOB '*[^0-9a-f]*' AND (${current.sql}) ORDER BY f.finding_id LIMIT 50`,[s.tenant,p.device_id,p.scan_cursor,...current.args]);
  for(const f of page) {
    result.scanned++;
    let normalizedFinding;
    try {normalizedFinding=await findingState(f.finding);} catch {result.unavailable++;continue;}
    const {state,generation}=normalizedFinding;
    const limit=['open','mitigated'].includes(state.resolution)?3:1;
    const prior=await one(repo,'SELECT COUNT(*) AS n,MAX(updated_at) AS latest FROM notification_outbox WHERE tenant_id=? AND device_id=? AND finding_id=? AND state_generation=?',[s.tenant,p.device_id,f.finding_id,generation]);
    if(prior.n>=limit)continue;
    const due=prior.n===0?'1=1':`NOT EXISTS(SELECT 1 FROM notification_outbox WHERE tenant_id=? AND device_id=? AND finding_id=? AND state_generation=? AND updated_at>${NOW}-${6*HOUR})`;
    const dueArgs=prior.n===0?[]:[s.tenant,p.device_id,f.finding_id,generation];
    const id=crypto.randomUUID(),created=(await one(repo,`SELECT ${NOW} AS now`)).now;
    const payload=JSON.stringify({schema_version:'sdc.notification.v1',notice_id:id,tenant:s.tenant,installation:s.installation,environment:s.environment,device_id:p.device_id,target_id:p.target_id,
      finding_id:f.finding_id,state_generation:generation,code:'FINDING_STATE_CHANGED',state,detail:'',created_at:created});
    const hash=await digest(payload);
    const guard=`(${current.sql}) AND EXISTS(SELECT 1 FROM vulnerability_findings WHERE tenant_id=? AND device_id=? AND finding_id=? AND finding=?)
      AND (SELECT COUNT(*) FROM notification_outbox WHERE tenant_id=? AND device_id=? AND finding_id=? AND state_generation=?)=? AND (${due})
      AND NOT EXISTS(SELECT 1 FROM notification_outbox WHERE tenant_id=? AND device_id=? AND finding_id=? AND (state IN ('pending','dispatching','unknown') OR state='failed' AND retryable=1 AND attempts<3)) AND $NOW=?`;
    try {
      await repo.commit(s.tenant,crypto.randomUUID(),repo.now(),'notification_queued',guard,[...current.args,s.tenant,p.device_id,f.finding_id,f.finding,s.tenant,p.device_id,f.finding_id,generation,prior.n,...dueArgs,s.tenant,p.device_id,f.finding_id,created],[
        [`INSERT INTO notification_outbox(tenant_id,device_id,notice_id,installation_id,environment,target_id,policy_revision,policy_epoch,realm_epoch,finding_id,state_generation,reminder,payload,payload_hash,state,created_at,updated_at,last_code)
          SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,'pending',$TIME,$TIME,'DELIVERY_PENDING' WHERE $COMMIT`,[s.tenant,p.device_id,id,s.installation,s.environment,p.target_id,p.revision,p.policy_epoch,p.realm_epoch,f.finding_id,generation,prior.n+1,payload,hash]],
      ]);result.queued++;
    } catch {result.conflicts++;}
  }
  await repo.commit(s.tenant,crypto.randomUUID(),repo.now(),'notification_scanned',`${current.sql} AND EXISTS(SELECT 1 FROM notification_policies WHERE tenant_id=? AND device_id=? AND scan_cursor=?)`,[...current.args,s.tenant,p.device_id,p.scan_cursor],[
    ['UPDATE notification_policies SET scan_cursor=?,scanned_at=MAX($TIME,scanned_at+1) WHERE tenant_id=? AND device_id=? AND $COMMIT',[page.length===50?page.at(-1).finding_id:'',s.tenant,p.device_id]],
  ]);
}

async function processRow(env,s,repo,g,row,notifier,result,inspect) {
  const realm=receiptRealm(env,row);
  if(!await one(repo,`SELECT 1 AS permitted WHERE ${realm.sql}`,realm.args)){result.unavailable++;return;}
  const update=(code,changes,params=[],extra={sql:'1=1',args:[]},options={})=>mutate(repo,s,row,code,changes,params,{sql:`(${realm.sql}) AND (${extra.sql})`,args:[...realm.args,...extra.args]},options);
  let n;
  try {n=await notice(row);} catch {
    // 不正payloadの行は再検査しても治らないためterminal化する(inspect側も'unknown'で
    // 毎時再選択され続けるのを止める)。
    await update('DELIVERY_INVALID_NOTICE',`state='canceled',retryable=0,last_code='DELIVERY_INVALID_NOTICE'`);
    result.canceled++;return;
  }
  const request={...binding(row),notice:n};
  let source=null,current=policyExists(g,row);
  if(!inspect&&n.code==='FINDING_STATE_CHANGED') {
    source=await one(repo,`SELECT f.finding FROM vulnerability_findings f WHERE f.tenant_id=? AND f.device_id=? AND f.finding_id=? AND (${current.sql})`,[s.tenant,row.device_id,row.finding_id,...current.args]);
    let generation=null;
    if(source)try {generation=(await findingState(source.finding)).generation;} catch { /* Invalid current state cannot authorize a send. */ }
    if(env.NOTIFICATIONS_ENABLED!=='true'||generation!==row.state_generation) {
      await update('DELIVERY_CANCELED',"state='canceled',retryable=0,last_code='DELIVERY_CANCELED'");result.canceled++;return;
    }
    current={sql:`(${current.sql}) AND EXISTS(SELECT 1 FROM vulnerability_findings WHERE tenant_id=? AND device_id=? AND finding_id=? AND finding=?)`,args:[...current.args,s.tenant,row.device_id,row.finding_id,source.finding]};
  } else if(!inspect&&env.NOTIFICATIONS_ENABLED!=='true') {
    // 基盤イベントも新規send停止時はcancelする(既発送の収束(inspect)は継続)。
    await update('DELIVERY_CANCELED',"state='canceled',retryable=0,last_code='DELIVERY_CANCELED'");result.canceled++;return;
  }
  if(!capable(notifier)) {
    await update('DELIVERY_UNAVAILABLE',"last_code='DELIVERY_UNAVAILABLE',next_due=$TIME+?",[300000]);result.unavailable++;return;
  }
  if(!await one(repo,`SELECT 1 AS permitted WHERE ${quota}`)) {
    await update('DELIVERY_QUOTA_BLOCKED',"last_code='DELIVERY_QUOTA_BLOCKED',next_due=$TIME+?",[300000]);result.unavailable++;return;
  }
  if(inspect) {
    await update('DELIVERY_UNKNOWN',"state='unknown',inspections=inspections+1,last_code='DELIVERY_UNKNOWN',next_due=$TIME+?",[Math.min(6*HOUR,300000*2**Math.min(row.inspections,6))],{sql:'1=1',args:[]},{budget:true});
    row={...row,state:'unknown',inspections:row.inspections+1};
    const saved=rowGuard(s,row);
    if(!await one(repo,`SELECT 1 AS permitted WHERE (${realm.sql}) AND (${saved.sql})`,[...realm.args,...saved.args])){result.unavailable++;return;}
  } else {
    await update('DELIVERY_PENDING',"state='dispatching',attempts=attempts+1,retryable=0,last_attempt_at=$TIME,last_code='DELIVERY_PENDING',next_due=$TIME+?",[300000],current,{budget:true});
    row={...row,state:'dispatching',attempts:row.attempts+1};
    const saved=rowGuard(s,row);
    // Last primary read is immediately before the irreversible adapter boundary.
    if(env.NOTIFICATIONS_ENABLED!=='true'||!await one(repo,`SELECT 1 AS permitted WHERE (${realm.sql}) AND (${current.sql}) AND (${saved.sql})`,[...realm.args,...current.args,...saved.args])) {
      await update('DELIVERY_CANCELED',"state='canceled',retryable=0,last_code='DELIVERY_CANCELED'");result.canceled++;return;
    }
  }
  let proof={state:'unknown',receipt:null,retryable:false};
  try {proof=response(await boundedCall(notifier,inspect?'inspect':'dispatch',request),request);} catch { /* Persist uncertainty; never repeat a possibly delivered POST. */ }
  const retry=proof.state==='failed'&&proof.retryable&&row.attempts<3;
  const code=proof.state==='accepted'?'DELIVERY_ACCEPTED':proof.state==='failed'?(retry?'DELIVERY_RETRY_PENDING':'DELIVERY_FAILED'):'DELIVERY_UNKNOWN';
  await update(code,"state=?,receipt_id=COALESCE(?,receipt_id),retryable=?,last_code=?,accepted_at=CASE WHEN ?='accepted' THEN $TIME ELSE accepted_at END,next_due=$TIME+?",
    [proof.state,proof.receipt,Number(retry),code,proof.state,proof.state==='failed'?(row.attempts===1?300000:1800000):300000]);
  result[proof.state]++;
}

export async function runNotifications(env,s,repo,{notifier}={}) {
  repo.tenant(s.tenant);const result=summary();
  if(s.tenant==='self'){result.code='notifications_disabled';return result;}
  const g=currentPolicy(env,s);
  if(env.NOTIFICATIONS_ENABLED==='true')try {await enqueue(env,s,repo,g,result);} catch {result.conflicts++;}
  // Reserve half the bounded work for old receipts, so unknown outcomes and new
  // pending notices cannot starve each other. Revocation never authorizes a resend.
  let inspected=0;
  for(const inspect of [true,false]) {
    const state=inspect?"state IN ('dispatching','unknown')":"(state='pending' OR state='failed' AND retryable=1 AND attempts<3)";
    const pending=await rows(repo,`SELECT * FROM notification_outbox WHERE tenant_id=? AND installation_id=? AND environment=? AND ${state} AND next_due<=${NOW} ORDER BY checked_at,created_at,notice_id LIMIT 25`,[s.tenant,s.installation,s.environment]);
    if(inspect)inspected=pending.length;
    for(const row of pending)try {await processRow(env,s,repo,g,row,notifier,result,inspect);} catch {result.conflicts++;}
  }
  if(result.failed+result.unknown+result.unavailable+result.conflicts>0)result.code='notifications_partial';
  else if(env.NOTIFICATIONS_ENABLED!=='true'&&inspected===0)result.code='notifications_disabled';
  return result;
}

// 基盤イベント通知: finding無関係のイベントを、同じ policy(consent・target束縛)と
// outbox・dedupe経路で配送する。finding_idは code+dedupeKey の合成hashで、
// dedupeKeyに発生単位(rollout revision/日次bucket)を含めて再発時の再通知を許す。
export async function queueSystemNotice(repo,env,s,g,{code,deviceId,dedupe,detail='',limit=1}) {
  check(NOTICE_CODES.includes(code)&&code!=='FINDING_STATE_CHANGED');
  const p=await one(repo,`SELECT p.* FROM notification_policies p WHERE (${g.sql}) AND p.device_id=? AND p.enabled=1 ORDER BY p.scanned_at,p.target_id LIMIT 1`,[...g.args,deviceId]);
  if(!p)return false;
  const findingId=await digest(`${code}:${dedupe}`);
  const state={resolution:'open',version_match:'unknown',exposure:'unknown',intel_health:'fresh',kev_health:'unavailable',known_exploited:null,kind:'vulnerability'};
  const generation=await digest(JSON.stringify(state));
  const prior=await one(repo,'SELECT COUNT(*) AS n FROM notification_outbox WHERE tenant_id=? AND device_id=? AND finding_id=? AND state_generation=?',[s.tenant,deviceId,findingId,generation]);
  if((prior?.n??0)>=limit)return false;
  const current=policyExists(g,p);
  const id=crypto.randomUUID(),created=(await one(repo,`SELECT ${NOW} AS now`)).now;
  const payload=JSON.stringify({schema_version:'sdc.notification.v1',notice_id:id,tenant:s.tenant,installation:s.installation,environment:s.environment,
    device_id:deviceId,target_id:p.target_id,finding_id:findingId,state_generation:generation,code,state,detail,created_at:created});
  const hash=await digest(payload);
  const guard=`(${current.sql})
    AND (SELECT COUNT(*) FROM notification_outbox WHERE tenant_id=? AND device_id=? AND finding_id=? AND state_generation=?)=?
    AND NOT EXISTS(SELECT 1 FROM notification_outbox WHERE tenant_id=? AND device_id=? AND finding_id=? AND state_generation=? AND state IN ('pending','dispatching','unknown'))`;
  try {
    await repo.commit(s.tenant,crypto.randomUUID(),repo.now(),'notification_queued',guard,
      [...current.args,s.tenant,deviceId,findingId,generation,prior.n,s.tenant,deviceId,findingId,generation],[
      [`INSERT INTO notification_outbox(tenant_id,device_id,notice_id,installation_id,environment,target_id,policy_revision,policy_epoch,realm_epoch,finding_id,state_generation,reminder,payload,payload_hash,state,created_at,updated_at,last_code)
        SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,'pending',$TIME,$TIME,'DELIVERY_PENDING' WHERE $COMMIT`,
        [s.tenant,deviceId,id,s.installation,s.environment,p.target_id,p.revision,p.policy_epoch,p.realm_epoch,findingId,generation,1,payload,hash]],
    ]);
    return true;
  } catch {return false;}
}

// 定期sweep: 本scopeに関係する基盤イベントをqueueする(配送自体は既存outbox経路)。
export async function notifyLifecycleEvents(env,s,repo,now,{offlineMs=86400000,blockedMs=86400000,day=new Date(now).toISOString().slice(0,10)}={}) {
  const g=currentPolicy(env,s);let queued=0;
  if(s.tenant==='self'||!g.sql.includes('p.tenant_id'))return {queued};
  const mcs=await one(repo,"SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='mcs_rollouts'");
  if(mcs) {
    // ROLLOUT_AUTO_PAUSED: 本tenant端末を巻き込んでauto-pause(またはpause状態継続)したrollout。
    // dedupeはrevision単位なのでpause/再開を繰り返すと各pauseで通知される。
    const paused=await rows(repo,`SELECT r.rollout_id,r.revision,r.pause_reason,MIN(o.device_id) AS device_id
      FROM mcs_rollouts r JOIN mcs_auto_operations o ON o.rollout_id=r.rollout_id
      WHERE o.tenant_id=? AND r.status='paused' AND r.pre_pause_status IS NOT NULL GROUP BY r.rollout_id ORDER BY r.rollout_id LIMIT 25`,[s.tenant]);
    for(const r of paused)
      if(await queueSystemNotice(repo,env,s,g,{code:'ROLLOUT_AUTO_PAUSED',deviceId:r.device_id,dedupe:`${r.rollout_id}:${r.revision}`,
        detail:`rollout ${r.rollout_id} paused (${r.pause_reason??'unknown'})`}))queued++;
    // ROLLOUT_BLOCKED: awaiting_approvalが閾値超滞留(オペレータ対応待ち)。日次で再通知。
    const blocked=await rows(repo,`SELECT r.rollout_id,MIN(o.device_id) AS device_id
      FROM mcs_rollouts r JOIN mcs_auto_operations o ON o.rollout_id=r.rollout_id
      WHERE o.tenant_id=? AND r.status='awaiting_approval' AND r.updated_at<=? GROUP BY r.rollout_id ORDER BY r.rollout_id LIMIT 25`,[s.tenant,now-blockedMs]);
    for(const r of blocked)
      if(await queueSystemNotice(repo,env,s,g,{code:'ROLLOUT_BLOCKED',deviceId:r.device_id,dedupe:`${r.rollout_id}:${day}`,
        detail:`rollout ${r.rollout_id} awaiting_approval`}))queued++;
  }
  // DEVICE_OFFLINE: contactが閾値超ないactive端末。日次で再通知。
  const offline=await rows(repo,`SELECT device_id FROM devices WHERE tenant_id=? AND installation_id=? AND environment=? AND state='active'
    AND COALESCE(last_contact_at,0)<=? AND COALESCE(last_contact_at,0)>0 ORDER BY device_id LIMIT 25`,[s.tenant,s.installation,s.environment,now-offlineMs]);
  for(const d of offline)
    if(await queueSystemNotice(repo,env,s,g,{code:'DEVICE_OFFLINE',deviceId:d.device_id,dedupe:`${d.device_id}:${day}`,detail:'device offline >24h'}))queued++;
  // telemetryの固定カウンタだけを見る基盤通知。患者情報・自由文・job payloadは読まない。
  // 送信を一度も開始していない端末は、明示opt-inの有無を中央が区別できないため欠損通知の対象外。
  const telemetry=await rows(repo,`SELECT a.device_id,a.last_received_at AS received_at,m.errors_total,m.disk_free_mb,m.semantic_pending,m.semantic_oldest_age_seconds,
      m.extract_qc_pending,m.extract_qc_oldest_age_seconds,m.notification_pending_cards,m.notification_oldest_pending_age_seconds
    FROM device_telemetry_activity a JOIN devices d ON d.tenant_id=a.tenant_id AND d.device_id=a.device_id
    LEFT JOIN device_telemetry_metrics m ON m.tenant_id=a.tenant_id AND m.device_id=a.device_id AND m.report_id=a.last_report_id
    WHERE a.tenant_id=? AND d.installation_id=? AND d.environment=? AND d.state='active'
    ORDER BY a.device_id LIMIT 50`,[s.tenant,s.installation,s.environment]);
  for(const m of telemetry) {
    if((m.errors_total??0)>=3&&await queueSystemNotice(repo,env,s,g,{code:'TELEMETRY_ERRORS',deviceId:m.device_id,dedupe:`${m.device_id}:${day}`,
      detail:`telemetry errors total=${m.errors_total}`}))queued++;
    if(m.disk_free_mb!==null&&m.disk_free_mb<10240&&await queueSystemNotice(repo,env,s,g,{code:'TELEMETRY_DISK_LOW',deviceId:m.device_id,dedupe:`${m.device_id}:${day}`,
      detail:`disk free ${m.disk_free_mb}MB`}))queued++;
    const stalled=[
      ['semantic',m.semantic_pending,m.semantic_oldest_age_seconds],
      ['extract_qc',m.extract_qc_pending,m.extract_qc_oldest_age_seconds],
      ['notification',m.notification_pending_cards,m.notification_oldest_pending_age_seconds],
    ].filter(([,pending,age])=>(pending??0)>0&&(age??0)>=21600).map(([name])=>name);
    if(stalled.length&&await queueSystemNotice(repo,env,s,g,{code:'TELEMETRY_JOBS_STALLED',deviceId:m.device_id,dedupe:`${m.device_id}:${day}`,
      detail:`stalled queues ${stalled.join(',')}`}))queued++;
    if(now-m.received_at>=93600000&&await queueSystemNotice(repo,env,s,g,{code:'TELEMETRY_MISSING',deviceId:m.device_id,dedupe:`${m.device_id}:${day}`,
      detail:'telemetry missing >26h after prior reports'}))queued++;
  }
  return {queued};
}
