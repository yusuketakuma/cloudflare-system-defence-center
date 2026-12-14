import { createPlatformLogObserver, reportPlatformFailure } from './diagnostics/platform-logs.js';
import { HttpError, readJSON, exactFields, digest, strictJSON } from '../src/security.js';
import { FleetRepository } from './repository.js';
import { boundary, scope, response, uuid, keyFormat, version, randomHex, encryptKey, verifyDevice, bytes } from './crypto.js';
import { receiveInventory, cleanupInventory } from './inventory.js';
import { receiveTelemetry } from './telemetry.js';
import { contactGapWrite } from './history.js';
import { createDetection } from './detection.js';
import { resolveDeviceScope, tenantRealmGuard } from './tenancy.js';
import { reconcileTenantStop, runRetention } from './retention.js';
import { AutoRepository } from './releases/auto/repository.js';
import { reconcileOrphanedStarts } from './releases/auto/releases.js';
import { reconcilePublications } from './releases/auto/publication.js';
import { detectRolloutAutoPause, reconcileRolloutWaves } from './releases/auto/rollout.js';
import { runNotifications, notifyLifecycleEvents } from './notifications.js';
import { createNotificationAdapter } from './notification-adapter.js';
import { auditChainSweep, auditDigestSweep } from './audit-integrity.js';
import { integritySweep } from './integrity.js';
import { createBeaconForwarder } from './diagnostics/beacon.js';
import { provisionDeviceRequest } from './provision.js';

export const CONSENT='sdc-self-monitoring-v1';
export const CUSTOMER_CONSENT='sdc-customer-monitoring-v1';
const fields=(body,keys)=>exactFields(body,keys);
function check(condition,code='INVALID_FIELDS') { if(!condition) throw new HttpError(400,code); }
const enrollmentView=(row,env)=>({claim_id:row.claim_id,device_id:row.device_id,key_id:row.key_id,audience:env.AUDIENCE,state:row.state,pending_expires_at:row.pending_expires_at});
const displayLabel=(value,max)=>typeof value==='string'&&[...value].length>=1&&[...value].length<=max&&!/[\x00-\x1f\x7f]/.test(value);

async function claim(body,env,s,repo,id,now) {
  fields(body,['claim_id','token','key','connector_version',...(s.tenant==='self'?[]:['credential_storage'])]);
  if(s.tenant!=='self')check(body.credential_storage==='keychain','KEYCHAIN_REQUIRED');
  check(uuid(body.claim_id)&&typeof body.token==='string'&&/^[A-Za-z0-9_-]{43}$/.test(body.token)&&keyFormat(body.key)&&version(body.connector_version)&&body.connector_version!==null);
  const hash=await digest(body.token), fingerprint=await digest(bytes(body.key));
  const row=await repo.one(s.tenant,'SELECT * FROM enrollments WHERE tenant_id=? AND token_hash=?',[hash]);
  if(!row) throw new HttpError(401,'TOKEN_DENIED');
  const realm=tenantRealmGuard(env,s),realmEpoch=realm.legacySelf?null:env.REALM_EPOCH;
  if(row.realm_epoch!==realmEpoch||!await repo.db.prepare('SELECT 1 AS permitted WHERE '+realm.sql).bind(...realm.args).first())throw new HttpError(403,'ENROLLMENT_DENIED');
  const replay=row.claim_id===body.claim_id&&row.fingerprint===fingerprint&&row.installation_id===s.installation;
  if(replay) {
    if(!['claimed','admin_approved'].includes(row.state)||row.pending_expires_at<=now) throw new HttpError(409,'ENROLLMENT_CONFLICT');
    // No state change: reread primary and return the existing identity, never the key.
    return enrollmentView(row,env);
  }
  if(row.state!=='issued'||row.token_expires_at<=now||row.environment!==s.environment) throw new HttpError(409,'ENROLLMENT_CONFLICT');
  const device=crypto.randomUUID(), key=crypto.randomUUID(), ciphertext=await encryptKey(env,s,device,key,body.key);
  now=repo.now();
  const guard="EXISTS(SELECT 1 FROM enrollments WHERE tenant_id=? AND enrollment_id=? AND token_hash=? AND state='issued' AND token_expires_at>$NOW AND environment=? AND installation_id=? AND realm_epoch IS ?) AND (SELECT COUNT(*) FROM devices WHERE tenant_id=? AND installation_id=? AND state='pending')<4 AND ("+realm.sql+")";
  await repo.commit(s.tenant,id,now,'pending',guard,[s.tenant,row.enrollment_id,hash,s.environment,s.installation,realmEpoch,s.tenant,s.installation,...realm.args],[
    [`INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) SELECT ?,?,?,?,?, 'pending',$TIME WHERE $COMMIT`,[s.tenant,device,s.installation,s.environment,row.alias]],
    [`INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,expires_at,realm_epoch)
      SELECT ?,?,?,1,'pending',?,?,?,$TIME,$TIME+86400000,? WHERE $COMMIT`,[s.tenant,device,key,ciphertext,env.KEK_ID,fingerprint,realmEpoch]],
    [`UPDATE enrollments SET state='claimed',claim_id=?,device_id=?,key_id=?,fingerprint=?,pending_expires_at=$TIME+86400000 WHERE tenant_id=? AND enrollment_id=? AND $COMMIT`,[body.claim_id,device,key,fingerprint,s.tenant,row.enrollment_id]],
  ],{metered:true,audit:{action:'ENROLLMENT_CLAIMED',resource:row.enrollment_id}});
  return enrollmentView(await repo.enrollment(s.tenant,row.enrollment_id),env);
}

export function validateHeartbeat(b) {
  fields(b,['schema_version','event_id','sequence','observed_at','connector_version','installed','runtime','clock_status','dropped_events']);
  fields(b.installed,['mcs_commit','python_version','macos_version']); fields(b.runtime,['mode','mcs_process','loaded_commit']);
  const commit=v=>v===null||typeof v==='string'&&/^[0-9a-f]{40}$/.test(v);
  check(b.schema_version==='sdc.heartbeat.v1'&&uuid(b.event_id)&&Number.isSafeInteger(b.sequence)&&b.sequence>=1&&
    typeof b.observed_at==='string'&&/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(b.observed_at)&&Number.isFinite(Date.parse(b.observed_at))&&new Date(b.observed_at).toISOString()===b.observed_at.replace('Z','.000Z')&&
    version(b.connector_version)&&b.connector_version!==null&&version(b.installed.python_version)&&version(b.installed.macos_version)&&commit(b.installed.mcs_commit)&&commit(b.runtime.loaded_commit)&&
    ['standalone','hermes','unknown'].includes(b.runtime.mode)&&['running','stopped','unknown'].includes(b.runtime.mcs_process)&&['ok','skewed','unknown'].includes(b.clock_status)&&
    Number.isSafeInteger(b.dropped_events)&&b.dropped_events>=0);
}

async function heartbeat(b,env,s,repo,auth,id,now) {
  validateHeartbeat(b);
  auth.allowed="d.state='active' AND (c.status='active' OR (c.status='retiring' AND d.highest_sequence=? AND d.last_event_id=? AND d.last_body_hash=?))";
  auth.allowedArgs=[b.sequence,b.event_id,auth.bodyHash];
  const observed=Date.parse(b.observed_at);
  const guard=`EXISTS(SELECT 1 FROM devices d WHERE d.tenant_id=? AND d.device_id=? AND d.highest_sequence<=? AND (
    (d.highest_sequence<? AND NOT EXISTS(SELECT 1 FROM ingest_receipts r WHERE r.tenant_id=d.tenant_id AND r.device_id=d.device_id AND r.event_id=? AND r.expires_at>$NOW)) OR
    (d.highest_sequence=? AND d.last_event_id=? AND d.last_body_hash=?) OR
    EXISTS(SELECT 1 FROM ingest_receipts r WHERE r.tenant_id=d.tenant_id AND r.device_id=d.device_id AND r.event_id=? AND r.body_hash=? AND r.expires_at>$NOW) ))`;
  const prior=await repo.device(s.tenant,auth.device);
  const receipt=await repo.one(s.tenant,'SELECT * FROM ingest_receipts WHERE tenant_id=? AND device_id=? AND event_id=? AND expires_at>?',[auth.device,b.event_id,now]);
  if(receipt&&receipt.body_hash!==auth.bodyHash) throw new HttpError(409,'BODY_CONFLICT');
  if(b.sequence<prior.highest_sequence) throw new HttpError(409,'SEQUENCE_CONFLICT');
  now=repo.now();
  const observation=observed>now+300000?'future':observed<now-86400000?'old':b.clock_status!=='ok'?'clock_untrusted':prior.last_observed_at!==null&&observed<prior.last_observed_at?'out_of_order':'normal';
  const usable=observation==='normal';
  const summary=JSON.stringify({installed:b.installed,runtime:b.runtime,clock_status:b.clock_status}),stateHash=await digest(summary);
  const outcome={sql:"CASE WHEN EXISTS(SELECT 1 FROM devices WHERE tenant_id=? AND device_id=? AND highest_sequence=?) THEN 'duplicate' ELSE 'accepted' END",args:[s.tenant,auth.device,b.sequence]};
  const saved=await repo.commit(s.tenant,id,now,outcome,guard,[s.tenant,auth.device,b.sequence,b.sequence,b.event_id,b.sequence,b.event_id,auth.bodyHash,b.event_id,auth.bodyHash],[
    [`INSERT INTO ingest_receipts(tenant_id,device_id,event_id,sequence,body_hash,received_at,expires_at) SELECT ?,?,?,?,?,$TIME,$TIME+86400000 WHERE $COMMIT AND EXISTS(SELECT 1 FROM devices WHERE tenant_id=? AND device_id=? AND highest_sequence<?) ON CONFLICT(tenant_id,device_id,event_id) DO UPDATE SET sequence=excluded.sequence,body_hash=excluded.body_hash,received_at=excluded.received_at,expires_at=excluded.expires_at WHERE ingest_receipts.expires_at<=excluded.received_at`,[s.tenant,auth.device,b.event_id,b.sequence,auth.bodyHash,s.tenant,auth.device,b.sequence]],
    [`INSERT INTO heartbeat_transitions(tenant_id,device_id,transition_id,event_id,observed_at,received_at,summary,state_hash) SELECT ?,?,?,?,?, $TIME,?,? WHERE $COMMIT AND EXISTS(SELECT 1 FROM devices WHERE tenant_id=? AND device_id=? AND highest_sequence<? AND (last_state_hash IS NULL OR last_state_hash!=?))`,[s.tenant,auth.device,crypto.randomUUID(),b.event_id,observed,summary,stateHash,s.tenant,auth.device,b.sequence,stateHash]],
    contactGapWrite(s.tenant,auth.device,b.sequence),
    [`UPDATE devices SET last_contact_at=CASE WHEN highest_sequence<? THEN MAX(COALESCE(last_contact_at,0),$TIME) ELSE last_contact_at END,
      last_reported_at=CASE WHEN highest_sequence<? THEN ? ELSE last_reported_at END,
      last_clock_status=CASE WHEN highest_sequence<? THEN ? ELSE last_clock_status END,
      observation_status=CASE WHEN highest_sequence<? THEN CASE WHEN ?='normal' AND last_observed_at>? THEN 'out_of_order' ELSE ? END ELSE observation_status END, snapshot=CASE WHEN highest_sequence<? AND ? AND (last_observed_at IS NULL OR last_observed_at<?) THEN ? ELSE snapshot END,
      last_observed_at=CASE WHEN highest_sequence<? AND ? AND (last_observed_at IS NULL OR last_observed_at<?) THEN ? ELSE last_observed_at END,
      last_event_id=CASE WHEN highest_sequence<? THEN ? ELSE last_event_id END,last_body_hash=CASE WHEN highest_sequence<? THEN ? ELSE last_body_hash END,
      last_state_hash=CASE WHEN highest_sequence<? THEN ? ELSE last_state_hash END,highest_sequence=MAX(highest_sequence,?) WHERE tenant_id=? AND device_id=? AND $COMMIT`,[b.sequence,b.sequence,observed,b.sequence,b.clock_status,b.sequence,observation,observed,observation,b.sequence,usable?1:0,observed,JSON.stringify(b),b.sequence,usable?1:0,observed,observed,b.sequence,b.event_id,b.sequence,auth.bodyHash,b.sequence,stateHash,b.sequence,s.tenant,auth.device]],
  ],{auth,metered:true});
  return {code:saved,server_time:new Date(repo.acceptedAt).toISOString()};
}

async function enrollmentRequest(path,b,env,s,repo,auth,id,now) {
  const confirm=path.endsWith('/confirm');
  fields(b,confirm?['claim_id','consent_revision']:['claim_id']);check(uuid(b.claim_id));
  // status照合は鍵ローテーション後も可能にするため(claim_id,device_id)で引き、
  // key_id一致はconfirm(pending期のみ)だけに要求する。
  const row=await repo.one(s.tenant,'SELECT * FROM enrollments WHERE tenant_id=? AND claim_id=? AND device_id=?',[b.claim_id,auth.device]);
  if(confirm&&row&&row.key_id!==auth.key)throw new HttpError(403,'ENROLLMENT_DENIED');
  now=repo.now();
  const consent=s.tenant==='self'?CONSENT:CUSTOMER_CONSENT;
  if(!row||row.environment!==s.environment||row.installation_id!==s.installation||row.consent_revision!==consent||!['claimed','admin_approved','active'].includes(row.state)||row.state!=='active'&&row.pending_expires_at<=now) throw new HttpError(403,'ENROLLMENT_DENIED');
  if(confirm) check(b.consent_revision===consent,'CONSENT_MISMATCH');
  const installation=await repo.one(s.tenant,'SELECT display_name FROM installations WHERE tenant_id=? AND installation_id=?',[s.installation]);
  // 503: installation行不存在/表示名が格納不能な値のときの fail-closed 拒否(オラクル回避で404を返さない)。
  if(!displayLabel(installation?.display_name,512)||!displayLabel(row.alias,40))throw new HttpError(503,'ENROLLMENT_METADATA_UNAVAILABLE');
  const alreadyActive=row.state==='active';
  auth.allowed=alreadyActive?"d.state='active' AND c.status='active'":"d.state='pending' AND c.status='pending'";
  const guard=alreadyActive?"EXISTS(SELECT 1 FROM enrollments WHERE tenant_id=? AND enrollment_id=? AND state='active')":
    `EXISTS(SELECT 1 FROM enrollments WHERE tenant_id=? AND enrollment_id=? AND pending_expires_at>$NOW AND state ${confirm?"='admin_approved'":"IN ('claimed','admin_approved')"})${confirm?" AND NOT EXISTS(SELECT 1 FROM devices WHERE tenant_id=? AND installation_id=? AND state='active')":''}`;
  const args=alreadyActive?[s.tenant,row.enrollment_id]:[s.tenant,row.enrollment_id,...(confirm?[s.tenant,s.installation]:[])];
  await repo.commit(s.tenant,id,now,confirm||alreadyActive?'active':'pending',guard,args,confirm&&!alreadyActive?[
    ["UPDATE devices SET state='active',policy_epoch=policy_epoch+1,last_contact_at=$TIME WHERE tenant_id=? AND device_id=? AND $COMMIT",[s.tenant,auth.device]],
    ["UPDATE device_credentials SET status='active',expires_at=NULL WHERE tenant_id=? AND device_id=? AND key_id=? AND $COMMIT",[s.tenant,auth.device,auth.key]],
    ["UPDATE enrollments SET state='active' WHERE tenant_id=? AND enrollment_id=? AND $COMMIT",[s.tenant,row.enrollment_id]],
  ]:[],{auth,metered:true,...(confirm&&!alreadyActive?{audit:{action:'DEVICE_CONFIRMED',resource:auth.device}}:{})});
  const saved=await repo.enrollment(s.tenant,row.enrollment_id);
  if(!displayLabel(saved?.alias,40))throw new HttpError(503,'ENROLLMENT_METADATA_UNAVAILABLE');
  return {...enrollmentView(saved,env),tenant_name:installation.display_name,environment:s.environment,alias:saved.alias,data_scope:'version-process-status-only',fingerprint:saved.fingerprint.slice(0,16),consent_revision:consent};
}

async function rotation(path,b,env,s,repo,auth,id,now) {
  const prepare=path.endsWith('/prepare'), commit=path.endsWith('/commit');
  fields(b,prepare?['rotation_id','key']:['rotation_id']);check(uuid(b.rotation_id)&&(!prepare||keyFormat(b.key)));
  const existing=await repo.one(s.tenant,'SELECT * FROM device_credentials WHERE tenant_id=? AND device_id=? AND rotation_id=?',[auth.device,b.rotation_id]);
  auth.allowed=`d.state='active' AND c.status ${prepare?"='active'":commit?"IN ('prepared','active')":"IN ('active','retiring','prepared')"}`;
  let writes=[], guard='1=1', args=[], result=existing?.status??'missing', keyId=existing?.key_id??null;
  if(prepare) {
    const fp=await digest(bytes(b.key));
    if(fp===auth.credential.fingerprint) throw new HttpError(409,'KEY_REUSE_DENIED');
    if(existing && existing.fingerprint!==fp) throw new HttpError(409,'ROTATION_CONFLICT');
    if(existing) { if(existing.status!=='prepared'||existing.previous_key_id!==auth.key) throw new HttpError(409,'ROTATION_CONFLICT'); }
    else {
      keyId=crypto.randomUUID();result='prepared';
      const ciphertext=await encryptKey(env,s,auth.device,keyId,b.key);now=repo.now();
      guard="NOT EXISTS(SELECT 1 FROM device_credentials WHERE tenant_id=? AND device_id=? AND (status='prepared' OR fingerprint=?))";args=[s.tenant,auth.device,fp];
      writes=[[`INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,expires_at,rotation_id,previous_key_id,realm_epoch)
        SELECT ?,?,?,(SELECT MAX(generation)+1 FROM device_credentials WHERE tenant_id=? AND device_id=?),'prepared',?,?,?,$TIME,$TIME+86400000,?,?,realm_epoch FROM device_credentials WHERE tenant_id=? AND device_id=? AND key_id=? AND $COMMIT`,[s.tenant,auth.device,keyId,s.tenant,auth.device,ciphertext,env.KEK_ID,fp,b.rotation_id,auth.key,s.tenant,auth.device,auth.key]]];
    }
  } else if(commit) {
    if(!existing||existing.key_id!==auth.key||!['prepared','active'].includes(existing.status)) throw new HttpError(409,'ROTATION_CONFLICT');
    keyId=existing.key_id;result='active';
    guard="EXISTS(SELECT 1 FROM device_credentials WHERE tenant_id=? AND device_id=? AND key_id=? AND rotation_id=? AND status IN ('prepared','active'))";args=[s.tenant,auth.device,auth.key,b.rotation_id];
    if(existing.status==='prepared') {
      guard+=" AND EXISTS(SELECT 1 FROM device_credentials WHERE tenant_id=? AND device_id=? AND key_id=? AND status='active')";args.push(s.tenant,auth.device,existing.previous_key_id);
      writes=[
        ["UPDATE device_credentials SET status='retiring',expires_at=$TIME+86400000 WHERE tenant_id=? AND device_id=? AND key_id=? AND status='active' AND $COMMIT",[s.tenant,auth.device,existing.previous_key_id]],
        ["UPDATE device_credentials SET status='active',expires_at=NULL WHERE tenant_id=? AND device_id=? AND key_id=? AND status='prepared' AND $COMMIT",[s.tenant,auth.device,auth.key]],
        ["UPDATE devices SET policy_epoch=policy_epoch+1 WHERE tenant_id=? AND device_id=? AND $COMMIT",[s.tenant,auth.device]],
      ];
    }
  }
  await repo.commit(s.tenant,id,now,result,guard,args,writes,{auth,metered:true,...(prepare||commit?{audit:{action:prepare?'KEY_PREPARED':'KEY_COMMITTED',resource:auth.device}}:{})});
  return {rotation_id:b.rotation_id,key_id:keyId,state:result};
}

// env由来の静的配送設定(NOTIFY_CHANNELS JSON: {"tenant/target_id":{url,secret}})から
// 実adapterを構築する。関数を持つenvオブジェクト(env.NOTIFIER等)は絶対に採用しない。
function adapterFromEnv(env,fetcher) {
  if(typeof env.NOTIFY_CHANNELS!=='string'||env.NOTIFY_CHANNELS.length===0||env.NOTIFY_CHANNELS.length>16384)return null;
  try {return createNotificationAdapter({fetcher,channels:strictJSON(env.NOTIFY_CHANNELS)});}catch {return null;}
}
// observer未注入でもBEACON_URL+BEACON_KEYがあれば独立beaconへ転送する(ERR-05)。
function observerFromEnv(env,observer,fetcher) {
  const write=createBeaconForwarder({url:env.BEACON_URL,key:env.BEACON_KEY,fetcher});
  if(!write)return observer;
  const beacon=createPlatformLogObserver(write);
  if(!observer)return beacon;
  // 既定のconsole observerに加えて独立beaconにも転送する(ERR-05)。
  return async(record,options)=>{const a=await observer(record,options);const b=await beacon(record,options);return a||b;};
}

export function createIngest(clock=()=>Date.now(),fetcher=fetch,{restrictions,notifier,observer=null}={}) {
  const detection=createDetection({clock,fetcher});
  return {
    async fetch(request,env) {
      const id=crypto.randomUUID();
      try {
        const path=boundary(request,env,'INGEST_HOST');
        if(path==='/health'&&request.method==='GET') return response(200,{code:'ok'},id);
        if(request.method!=='POST'||!['/v2/enrollments/claim','/v2/enrollments/status','/v2/enrollments/confirm','/v2/heartbeats','/v2/device/suspend','/v2/keys/prepare','/v2/keys/commit','/v2/keys/status','/v2/inventory/pages','/v2/device/telemetry','/v2/provisioning/status','/v2/provisioning/ack'].includes(path)) throw new HttpError(400,'UNKNOWN_ROUTE');
        let s=scope(env);const {raw,body}=await readJSON(request),now=clock();
        // BOMはstrictJSONが剥がして受理するため、provisioning経路だけ生バイトで追加拒否する(多層防御)。
        if(path.startsWith('/v2/provisioning/')&&(request.headers.has('range')||raw[0]===239&&raw[1]===187&&raw[2]===191))throw new HttpError(400,'INVALID_JSON');
        if(path.endsWith('/claim')&&env.CUSTOMER_ENABLED==='true'&&typeof body.token==='string'&&/^[A-Za-z0-9_-]{43}$/.test(body.token)) {
          const row=await env.FLEET_DB.prepare('SELECT tenant_id,installation_id,environment FROM enrollments WHERE token_hash=?').bind(await digest(body.token)).first();
          if(!row)throw new HttpError(401,'TOKEN_DENIED');
          s={tenant:row.tenant_id,installation:row.installation_id,environment:row.environment};
        } else if(!path.endsWith('/claim')&&(env.CUSTOMER_ENABLED==='true'||env.REALM_EPOCH!==undefined)) {
          s=await resolveDeviceScope(env.FLEET_DB,{device_id:request.headers.get('x-sdc-device'),key_id:request.headers.get('x-sdc-key-id')},env);
        }
        if(s.environment!==env.ENVIRONMENT)throw new HttpError(403,'SCOPE_DENIED');
        const repo=new FleetRepository(env.FLEET_DB,clock,{tenant:s.tenant,globalLimits:env.CUSTOMER_ENABLED==='true'||env.REALM_EPOCH!==undefined});
        if(path.endsWith('/claim')) return response(202,await claim(body,env,s,repo,id,now),id);
        const auth=await verifyDevice(request,raw,env,s,repo,now);
        let data;
        if(path==='/v2/heartbeats') data=await heartbeat(body,env,s,repo,auth,id,now);
        else if(path.startsWith('/v2/provisioning/')) data=await provisionDeviceRequest(path,body,env,s,repo,auth,id,now);
        else if(path==='/v2/inventory/pages') data=await receiveInventory(body,env,s,repo,auth,id,now);
        else if(path==='/v2/device/telemetry') data=await receiveTelemetry(body,env,s,repo,auth,id,now);
        else if(path.startsWith('/v2/enrollments/')) data=await enrollmentRequest(path,body,env,s,repo,auth,id,now);
        else if(path.startsWith('/v2/keys/')) data=await rotation(path,body,env,s,repo,auth,id,now);
        else {
          fields(body,[]);auth.allowed="d.state='active' AND c.status='active'";
          await repo.commit(s.tenant,id,now,'suspended','1=1',[],[["UPDATE devices SET state='suspended',policy_epoch=policy_epoch+1 WHERE tenant_id=? AND device_id=? AND $COMMIT",[s.tenant,auth.device]]],{auth,audit:{action:'DEVICE_SUSPENDED',resource:auth.device}});
          data={code:'suspended'};
        }
        return response(200,data,id);
      } catch(e) {
        await reportPlatformFailure(observerFromEnv(env,observer,fetcher),'ingest',e,env,clock());
        return response(e instanceof HttpError?e.status:503,{code:e instanceof HttpError?e.code:'STORAGE_UNAVAILABLE'},id);
      }
    },
    async scheduled(_event,env) {
      try {
      scope(env);
      // Initial deployment supports at most 100 registered scopes and 100 pending releases per scope.
      const scopes=(await env.FLEET_DB.prepare(`SELECT tenant_id AS tenant,installation_id AS installation,environment FROM installations i
        WHERE environment=? AND (tenant_id='self' OR (?='true' AND EXISTS(SELECT 1 FROM tenant_contracts c WHERE c.tenant_id=i.tenant_id AND c.state IN ('active','stopping','revoked','retention')))
          OR EXISTS(SELECT 1 FROM tenant_stops t WHERE t.tenant_id=i.tenant_id AND t.installation_id=i.installation_id AND t.environment=i.environment AND t.state='stopping'))
        ORDER BY tenant_id,installation_id LIMIT 101`).bind(env.ENVIRONMENT,env.CUSTOMER_ENABLED??'false').all()).results;
      if(scopes.length>100)throw new HttpError(503,'SCHEDULER_SCOPE_LIMIT');
      let failures=0;const failedScopes=[];
      const contexts=scopes.map(s=>({s,repo:new FleetRepository(env.FLEET_DB,clock,{tenant:s.tenant,globalLimits:env.CUSTOMER_ENABLED==='true'||env.REALM_EPOCH!==undefined})}));
      for(const {s,repo}of contexts) {
        try {
          const pending=await repo.one(s.tenant,"SELECT COUNT(*) AS count FROM tenant_release_requests WHERE tenant_id=? AND installation_id=? AND environment=? AND state!='confirmed_absent'",[s.installation,s.environment]);
          if(pending.count>100)failures++;
          await reconcileTenantStop(env,s,repo,{restrictions});
        } catch { failures++;failedScopes.push(`${s.tenant}/${s.installation}:reconcile`); }
      }
      for(const {s,repo}of contexts) {
        let realm;
        try {realm=tenantRealmGuard(env,s,{lifecycle:true});}catch {failures++;failedScopes.push(`${s.tenant}/${s.installation}:realm`);continue;}
        const guard={sql:`(${realm.sql}) AND EXISTS(SELECT 1 FROM installations WHERE tenant_id=? AND installation_id=? AND environment=?)`,args:[...realm.args,s.tenant,s.installation,s.environment]};
        try {await repo.cleanup(s.tenant,clock(),{scope:s,guard});}catch {failures++;failedScopes.push(`${s.tenant}/${s.installation}:cleanup`);}
        if(env.INVENTORY_ENABLED==='true')try {await cleanupInventory(s,repo,{guard});}catch {failures++;failedScopes.push(`${s.tenant}/${s.installation}:inventory`);}
        try {await runRetention(env,s,repo);}catch {failures++;failedScopes.push(`${s.tenant}/${s.installation}:retention`);}
        try {await reconcileOrphanedStarts(new AutoRepository(env.FLEET_DB,clock,{tenant:s.tenant}),s.tenant,clock());}catch {failures++;failedScopes.push(`${s.tenant}/${s.installation}:orphan_reconcile`);}
        if(s.tenant==='self'){try{await detectRolloutAutoPause(new AutoRepository(env.FLEET_DB,clock,{tenant:s.tenant}),s.tenant,clock());}catch{failures++;failedScopes.push(`${s.tenant}/${s.installation}:auto_pause`);}try{await reconcileRolloutWaves(new AutoRepository(env.FLEET_DB,clock,{tenant:s.tenant}),s.tenant,clock());}catch {failures++;failedScopes.push(`${s.tenant}/${s.installation}:rollout_waves`);}}
        try {const result=await detection.refresh(env,s,repo);if(result.code==='partial'||result.code==='storage_unavailable'){failures++;failedScopes.push(`${s.tenant}/${s.installation}:detection`);}}catch {failures++;failedScopes.push(`${s.tenant}/${s.installation}:detection`);}
      }
      // 基盤イベント(rollout pause/blocked・端末offline)を同じconsent経路でqueueする。
      if(env.NOTIFICATIONS_ENABLED==='true')for(const {s,repo}of contexts)
        try {await notifyLifecycleEvents(env,s,repo,clock());}catch {failures++;failedScopes.push(`${s.tenant}/${s.installation}:lifecycle_notifications`);}
      // AT019: publicationはglobal対象のためscope loopの外で1回だけ再照合する。
      // flag OFF/GitHub未設定は内部でno-op、個別失敗はsummaryで握り潰さずfailuresへ数える。
      try {await reconcilePublications(env,{fetcher,now:clock()});}catch {failures++;}

      // Even when new sends are disabled, independently reconcile previously started notices.
      const delivery=notifier??adapterFromEnv(env,fetcher);
      for(const {s,repo}of contexts)try {
        const result=await runNotifications(env,s,repo,{notifier:delivery});
        if(result.code==='notifications_partial'||result.conflicts>0||result.failed>0||result.unknown>0||result.unavailable>0){failures++;failedScopes.push(`${s.tenant}/${s.installation}:notifications`);}
      }catch {failures++;failedScopes.push(`${s.tenant}/${s.installation}:notifications`);}
      // 監査hash chain・署名digest・integrity sweep(静的artifactのhash再検証)。
      for(const {s,repo}of contexts) {
        try {await auditChainSweep(repo,s.tenant,clock());}catch {failures++;failedScopes.push(`${s.tenant}/${s.installation}:audit_chain`);}
        try {await auditDigestSweep(repo,env,s.tenant,clock());}catch {failures++;failedScopes.push(`${s.tenant}/${s.installation}:audit_digest`);}
        try {const swept=await integritySweep(repo,s.tenant,clock());if(swept.mismatch>0){failures++;failedScopes.push(`${s.tenant}/${s.installation}:integrity`);}}catch {failures++;failedScopes.push(`${s.tenant}/${s.installation}:integrity`);}
      }
      if(failures) {
        // 失敗したscope・段階を監査へ残す(503コードのみでは原因追跡できないため)。
        try {
          const ins=env.FLEET_DB.prepare("INSERT INTO audit_events(tenant_id,audit_id,actor_kind,actor_id,action,resource_id,epoch,result,created_at) VALUES(?,?,'system','scheduler','SCHEDULER_FAILED',?,NULL,'failed',?)");
          for(const label of failedScopes.slice(0,100))await ins.bind(label.split('/')[0],crypto.randomUUID(),label,clock()).run();
        } catch { /* 監査挿入自体の失敗は上書きしない */ }
        throw new HttpError(503,'SCHEDULER_INCOMPLETE');
      }
      return {code:'complete',scopes:contexts.length};
      } catch(error) {
        await reportPlatformFailure(observerFromEnv(env,observer,fetcher),'retention',error,env,clock());
        throw error;
      }
    },
  };
}
export default createIngest(undefined,undefined,{observer:createPlatformLogObserver()});
