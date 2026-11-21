import { HttpError, readJSON, strictJSON, digest } from '../../src/security.js';
import { FleetRepository } from '../repository.js';
import { tenantRealmGuard } from '../tenancy.js';
import { verifiedAccessIdentity } from '../access.js';
import { boundary, response, uuid, keyFormat } from '../crypto.js';
import { validateWebObservation, validateWebQuery } from './contracts.js';
import { verifyWebRequest } from './crypto.js';
import { reportPlatformFailure } from '../diagnostics/platform-logs.js';

const NOW='(unixepoch()*1000)';
const ASSET_SNAPSHOT='json_array(a.tenant_id,a.asset_id,a.installation_id,a.environment,a.app_id,a.boundary_id,a.host,a.deployment_sha256,a.policy_epoch,a.realm_epoch,a.not_before,a.expires_at,a.minute_limit,a.day_limit,a.request_minute_limit,a.request_day_limit,a.query_minute_limit,a.retention_ms)';
const PRODUCER_SNAPSHOT='json_array(p.source_kind,p.max_coverage,p.producer_epoch,p.asset_policy_epoch,p.not_before,p.expires_at,c.credential_epoch,c.realm_epoch,c.keyring_revision,c.not_before,c.expires_at)';
const deny=(status=403,code='WEB_SCOPE_DENIED')=>{throw new HttpError(status,code);};
const check=(ok,status,code)=>{if(!ok)deny(status,code);};
const token=v=>typeof v==='string'&&/^[A-Za-z0-9:_-]{1,100}$/.test(v);
const scope=a=>({tenant:a.tenant_id,installation:a.installation_id,environment:a.environment});
function configured(env) {
  check(env.WEB_ENABLED==='true');
  check(env.FLEET_DB&&uuid(env.WEB_ASSET_ID)&&token(env.WEB_AUDIENCE)&&token(env.WEB_KEYRING_REVISION)&&token(env.REALM_EPOCH),503,'WEB_CONFIG_UNAVAILABLE');
}
async function asset(env) {
  const a=await env.FLEET_DB.prepare(`SELECT a.*,${ASSET_SNAPSHOT} AS snapshot FROM web_assets a WHERE a.asset_id=?`).bind(env.WEB_ASSET_ID).first();
  check(a);return a;
}
function assetGuard(env,a) {
  const realm=tenantRealmGuard(env,scope(a));check(!realm.legacySelf);
  return {sql:`(${realm.sql}) AND EXISTS(SELECT 1 FROM web_assets a WHERE a.asset_id=? AND ${ASSET_SNAPSHOT}=?
    AND a.state='active' AND a.realm_epoch=? AND a.not_before<=$NOW AND a.expires_at>$NOW)`,args:[...realm.args,a.asset_id,a.snapshot,env.REALM_EPOCH]};
}
async function permitted(db,guard) {return !!await db.prepare('SELECT 1 AS permitted WHERE '+guard.sql.replaceAll('$NOW',NOW)).bind(...guard.args).first();}
function producerGuard(env,a,row) {
  const current=assetGuard(env,a);
  return {sql:`(${current.sql}) AND EXISTS(SELECT 1 FROM web_producers p JOIN web_credentials c
    ON c.tenant_id=p.tenant_id AND c.producer_id=p.producer_id WHERE p.tenant_id=? AND p.asset_id=? AND p.producer_id=? AND c.key_id=?
    AND p.state='active' AND c.state='active' AND p.asset_policy_epoch=? AND c.realm_epoch=? AND c.keyring_revision=?
    AND p.not_before<=$NOW AND p.expires_at>$NOW AND c.not_before<=$NOW AND c.expires_at>$NOW AND ${PRODUCER_SNAPSHOT}=?)`,
  args:[...current.args,a.tenant_id,a.asset_id,row.producer_id,row.key_id,a.policy_epoch,env.REALM_EPOCH,env.WEB_KEYRING_REVISION,row.snapshot]};
}
const buckets={minute:'CAST($NOW/60000 AS INTEGER)',day:'CAST($NOW/86400000 AS INTEGER)',request_minute:'CAST($NOW/60000 AS INTEGER)',request_day:'CAST($NOW/86400000 AS INTEGER)',query_minute:'CAST($NOW/60000 AS INTEGER)'};
function quota(a,periods) {
  return {sql:periods.map(period=>`COALESCE((SELECT count FROM web_admission_usage WHERE tenant_id=? AND asset_id=? AND period=? AND bucket=${buckets[period]}),0)<?`).join(' AND '),
    args:periods.flatMap(period=>[a.tenant_id,a.asset_id,period,a[period+'_limit']])};
}
function usage(a,periods,{requestId=null}={}) {
  return periods.map(period=>[`INSERT INTO web_admission_usage(tenant_id,asset_id,period,bucket,count) SELECT ?,?,?,${buckets[period].replaceAll('$NOW','$TIME')},1 WHERE $COMMIT
    ${requestId?'AND EXISTS(SELECT 1 FROM web_observations WHERE tenant_id=? AND asset_id=? AND ingest_request_id=?)':''}
    ON CONFLICT(tenant_id,asset_id,period,bucket) DO UPDATE SET count=count+1`,[a.tenant_id,a.asset_id,period,...(requestId?[a.tenant_id,a.asset_id,requestId]:[])]]);
}
function audit(a,id,actor,action,resource) {
  return [`INSERT INTO audit_events(tenant_id,audit_id,actor_kind,actor_id,action,resource_id,result,created_at)
    SELECT ?,?,'system',?,?,?,'accepted',$TIME WHERE $COMMIT`,[a.tenant_id,id,actor,action,resource]];
}
function secret(env,key,{missing=503}={}) {
  let keys;
  try {
    check(typeof env.WEB_KEYS_JSON==='string'&&env.WEB_KEYS_JSON.length<=16384);
    keys=strictJSON(env.WEB_KEYS_JSON);check(keys&&typeof keys==='object'&&!Array.isArray(keys)&&Object.keys(keys).length<=8);
    check(Object.keys(keys).every(id=>uuid(id)&&keyFormat(keys[id])));
  } catch {deny(503,'WEB_KEYS_UNAVAILABLE');}
  // 未知のkey_idは署名検証不可=認証失敗として扱う(設定異常との区別のためステータスを分離)。
  check(Object.hasOwn(keys,key),missing,'WEB_UNAUTHENTICATED');return keys[key];
}
const receipt=row=>({schema_version:'sdc.web.receipt.v1',event_id:row.event_id,receipt_id:row.receipt_id,body_hash:row.body_hash,received_at:row.received_at,expires_at:row.expires_at});

export async function acceptWebObservation(request,env,clock=()=>Date.now()) {
  const {raw}=await readJSON(request),a=await asset(env),producer=request.headers.get('x-sdc-web-producer'),key=request.headers.get('x-sdc-web-key-id');
  check(uuid(producer)&&uuid(key),401,'WEB_UNAUTHENTICATED');
  check(!(raw[0]===239&&raw[1]===187&&raw[2]===191),400,'WEB_INVALID_EVENT');
  // 存在確認(producer/credential行)より先に署名検証を行い、unknown key/producer と署名不正を401に揃える。
  const auth=await verifyWebRequest(request,raw,{audience:env.WEB_AUDIENCE,secret:secret(env,key,{missing:401}),producerId:producer,keyId:key,now:clock()});
  const row=await env.FLEET_DB.prepare(`SELECT p.*,c.key_id,${PRODUCER_SNAPSHOT} AS snapshot FROM web_producers p JOIN web_credentials c
    ON c.tenant_id=p.tenant_id AND c.producer_id=p.producer_id WHERE p.tenant_id=? AND p.asset_id=? AND p.producer_id=? AND c.key_id=?`)
    .bind(a.tenant_id,a.asset_id,producer,key).first();check(row);
  const current=producerGuard(env,a,row);check(await permitted(env.FLEET_DB,current));
  const event=validateWebObservation(raw,{now:clock(),expected:{tenant:a.tenant_id,installation:a.installation_id,asset_id:a.asset_id,environment:a.environment,
    app_id:a.app_id,boundary_id:a.boundary_id,source_kind:row.source_kind,max_coverage:row.max_coverage}});
  const repo=new FleetRepository(env.FLEET_DB,clock,{tenant:a.tenant_id}),id=crypto.randomUUID();
  const prior=()=>repo.one(a.tenant_id,'SELECT * FROM web_observations WHERE tenant_id=? AND asset_id=? AND event_id=?',[a.asset_id,event.event_id]);
  const old=await prior();if(old)check(old.producer_id===producer&&old.body_hash===auth.bodyHash,409,'WEB_EVENT_CONFLICT');
  const capacity=quota(a,['minute','day']),requests=quota(a,['request_minute','request_day']);
  const nonce={sql:`NOT EXISTS(SELECT 1 FROM web_nonces WHERE tenant_id=? AND producer_id=? AND key_id=? AND nonce=? AND expires_at>$NOW AND request_hash!=?)`,
    args:[a.tenant_id,producer,key,auth.nonce,auth.requestHash]};
  const guard={sql:`(${current.sql}) AND (${nonce.sql}) AND ABS($NOW-?)<=300000 AND ?<=$NOW+999 AND ?>=$NOW-604800000
    AND (${requests.sql}) AND (EXISTS(SELECT 1 FROM web_observations WHERE tenant_id=? AND asset_id=? AND event_id=? AND producer_id=? AND body_hash=?) OR (${capacity.sql}))
    AND NOT EXISTS(SELECT 1 FROM web_observations WHERE tenant_id=? AND asset_id=? AND event_id=? AND (producer_id!=? OR body_hash!=?))`,
  args:[...current.args,...nonce.args,auth.signedAt,event.observed_at,event.observed_at,...requests.args,a.tenant_id,a.asset_id,event.event_id,producer,auth.bodyHash,...capacity.args,a.tenant_id,a.asset_id,event.event_id,producer,auth.bodyHash]};
  try {
    await repo.commit(a.tenant_id,id,clock(),'web_received',guard.sql,guard.args,[
      [`INSERT INTO web_nonces(tenant_id,producer_id,key_id,nonce,request_hash,expires_at) SELECT ?,?,?,?,?,$TIME+601000 WHERE $COMMIT
        ON CONFLICT(tenant_id,producer_id,key_id,nonce) DO UPDATE SET request_hash=excluded.request_hash,expires_at=excluded.expires_at`,[a.tenant_id,producer,key,auth.nonce,auth.requestHash]],
      [`INSERT INTO web_observations(tenant_id,asset_id,producer_id,event_id,body_hash,receipt_id,ingest_request_id,source_kind,coverage,observed_at,received_at,expires_at,payload)
        SELECT ?,?,?,?,?,?,?,?,?,?,$TIME,$TIME+?,? WHERE $COMMIT AND NOT EXISTS(SELECT 1 FROM web_observations WHERE tenant_id=? AND asset_id=? AND event_id=?)`,
      [a.tenant_id,a.asset_id,producer,event.event_id,auth.bodyHash,crypto.randomUUID(),id,event.source_kind,event.coverage,event.observed_at,a.retention_ms,JSON.stringify(event),a.tenant_id,a.asset_id,event.event_id]],
      ...usage(a,['minute','day'],{requestId:id}),...usage(a,['request_minute','request_day']),audit(a,id,producer,'WEB_OBSERVATION_RECEIVED',event.event_id),
    ]);
  } catch(error) {
    check(await permitted(env.FLEET_DB,current));
    check(await permitted(env.FLEET_DB,nonce),401,'WEB_NONCE_REUSED');
    const now=(await env.FLEET_DB.prepare('SELECT '+NOW+' AS now').first()).now;
    check(Math.abs(now-auth.signedAt)<=300000,401,'WEB_UNAUTHENTICATED');
    const saved=await prior();if(saved)check(saved.producer_id===producer&&saved.body_hash===auth.bodyHash,409,'WEB_EVENT_CONFLICT');
    check(await permitted(env.FLEET_DB,requests),429,'WEB_REQUEST_LIMIT');
    if(!saved)check(await permitted(env.FLEET_DB,capacity),429,'WEB_EVENT_LIMIT');throw error;
  }
  const saved=await prior();check(saved&&saved.producer_id===producer&&saved.body_hash===auth.bodyHash,409,'WEB_EVENT_CONFLICT');return receipt(saved);
}

function viewerGuard(env,a,identity) {
  const current=assetGuard(env,a);
  return {sql:`(${current.sql}) AND EXISTS(SELECT 1 FROM web_asset_grants g JOIN admin_memberships m
    ON m.tenant_id=g.tenant_id AND m.issuer=g.issuer AND m.subject=g.subject WHERE g.tenant_id=? AND g.asset_id=?
    AND m.active=1 AND g.issuer=? AND g.subject=? AND g.permission='web.read' AND g.realm_epoch=? AND g.asset_policy_epoch=?
    AND (g.tenant_id='self' OR g.tenant_policy_epoch=(SELECT policy_epoch FROM tenant_contracts WHERE tenant_id=g.tenant_id))
    AND g.revoked_at IS NULL AND g.not_before<=$NOW AND g.expires_at>$NOW)`,
  args:[...current.args,a.tenant_id,a.asset_id,identity.issuer,identity.subject,env.REALM_EPOCH,a.policy_epoch]};
}
async function queryObservations(request,env,clock,fetcher) {
  check(request.headers.get('origin')==='https://'+env.WEB_HOST,403,'ORIGIN_DENIED');
  const {raw}=await readJSON(request);check(!(raw[0]===239&&raw[1]===187&&raw[2]===191),400,'WEB_INVALID_EVENT');
  const query=validateWebQuery(raw),a=await asset(env);
  const identity=await verifiedAccessIdentity(request,env,clock(),fetcher);
  return readObservations(env,a,identity,query,clock);
}
async function readObservations(env,a,identity,query,clock) {
  const guard=viewerGuard(env,a,identity);
  check(await permitted(env.FLEET_DB,guard));
  const repo=new FleetRepository(env.FLEET_DB,clock,{tenant:a.tenant_id});
  const cursor=query.before?' AND (received_at<? OR received_at=? AND event_id<?)':'';
  const rows=await repo.rows(a.tenant_id,`SELECT producer_id,event_id,receipt_id,body_hash,received_at,expires_at,payload FROM web_observations
    WHERE tenant_id=? AND asset_id=? AND payload IS NOT NULL AND expires_at>${NOW} AND received_at+?>${NOW}${cursor}
    ORDER BY received_at DESC,event_id DESC LIMIT ?`,[a.asset_id,a.retention_ms,...(query.before?[query.before.received_at,query.before.received_at,query.before.event_id]:[]),query.limit]);
  const refs=JSON.stringify(rows.map(r=>[r.event_id,r.producer_id,r.body_hash]));
  const currentRows=`NOT EXISTS(SELECT 1 FROM json_each(?) j LEFT JOIN web_observations o ON o.tenant_id=? AND o.asset_id=? AND o.event_id=json_extract(j.value,'$[0]')
    AND o.producer_id=json_extract(j.value,'$[1]') WHERE o.payload IS NULL OR o.body_hash!=json_extract(j.value,'$[2]') OR o.expires_at<=$NOW OR o.received_at+?<=$NOW)`;
  const capacity=quota(a,['query_minute']),id=crypto.randomUUID();
  try {
    await repo.commit(a.tenant_id,id,clock(),'web_queried',`(${currentRows}) AND (${capacity.sql})`,[refs,a.tenant_id,a.asset_id,a.retention_ms,...capacity.args],
      [...usage(a,['query_minute']),audit(a,id,await digest(JSON.stringify([identity.issuer,identity.subject])),'WEB_OBSERVATIONS_READ',a.asset_id)],
      {admin:{...identity,guard:{sql:guard.sql.replaceAll('$NOW',NOW),args:guard.args}}});
  } catch(error) {check(await permitted(env.FLEET_DB,guard));check(await permitted(env.FLEET_DB,capacity),429,'WEB_QUERY_LIMIT');throw error;}
  return {schema_version:'sdc.web.v1',query_id:query.query_id,observations:rows.map(r=>({producer_id:r.producer_id,receipt:receipt(r),observation:strictJSON(r.payload)}))};
}

// Console supplies a verified Access identity and URL-derived scope, never a caller-selected asset.
export async function readConsoleWebObservations(env,s,identity,clock=()=>Date.now()) {
  configured(env);const a=await asset(env);
  check(s&&s.tenant===a.tenant_id&&s.installation===a.installation_id&&s.environment===a.environment&&s.environment===env.ENVIRONMENT);
  const data=await readObservations(env,a,identity,{schema_version:'sdc.web.v1',query_id:crypto.randomUUID(),limit:100,before:null},clock);
  return {asset:{asset_id:a.asset_id,app_id:a.app_id,boundary_id:a.boundary_id,host:a.host},...data};
}

export async function purgeWebPayloads(env,clock=()=>Date.now()) {
  configured(env);const a=await asset(env),s=scope(a),realm=tenantRealmGuard(env,s,{lifecycle:true});check(!realm.legacySelf);
  const repo=new FleetRepository(env.FLEET_DB,clock,{tenant:a.tenant_id}),id=crypto.randomUUID();
  await repo.commit(a.tenant_id,id,clock(),'web_retained',`(${realm.sql}) AND EXISTS(SELECT 1 FROM web_assets a WHERE a.asset_id=? AND ${ASSET_SNAPSHOT}=? AND a.realm_epoch=?)`,[...realm.args,a.asset_id,a.snapshot,env.REALM_EPOCH],[
    [`UPDATE web_observations SET payload=NULL WHERE tenant_id=? AND asset_id=? AND payload IS NOT NULL
      AND (expires_at<=$TIME OR received_at+?<=$TIME) AND $COMMIT`,[a.tenant_id,a.asset_id,a.retention_ms]],
    [`DELETE FROM web_nonces WHERE tenant_id=? AND producer_id IN(SELECT producer_id FROM web_producers WHERE tenant_id=? AND asset_id=?) AND expires_at<=$TIME AND $COMMIT`,[a.tenant_id,a.tenant_id,a.asset_id]],
    audit(a,id,'scheduled','WEB_PAYLOADS_PURGED',a.asset_id),
  ]);
}
export function createWebObserver(clock=()=>Date.now(),{fetcher=fetch,observer=null}={}) {
  return {async fetch(request,env) {
    const id=crypto.randomUUID();
    try {
      configured(env);const path=boundary(request,env,'WEB_HOST');
      check(request.method==='POST'&&!request.headers.has('range'),400,'UNKNOWN_ROUTE');
      const data=path==='/v2/web/observations'?await acceptWebObservation(request,env,clock):path==='/admin/v1/web/observations/query'?await queryObservations(request,env,clock,fetcher):deny(400,'UNKNOWN_ROUTE');
      return response(200,data,id);
    }catch(error){
      // ERR-05: web worker も platform-fault 記録経路へ接続する(observer注入時のみ)。
      if(observer)await reportPlatformFailure(observer,'web',error,env,clock(),{status:error instanceof HttpError?error.status:503}).catch(()=>({state:'unavailable'}));
      return response(error instanceof HttpError?error.status:503,{code:error instanceof HttpError?error.code:'WEB_UNAVAILABLE'},id);}
  },async scheduled(_event,env){
    try{await purgeWebPayloads(env,clock);}
    catch(error){if(observer)await reportPlatformFailure(observer,'web',error,env,clock()).catch(()=>({state:'unavailable'}));throw error;}
  }};
}
export default createWebObserver();
