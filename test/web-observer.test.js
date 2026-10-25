import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { D1, NOW, fleetEnv } from './support.js';
import { digest, hmac } from '../src/security.js';
import { webCanonical } from '../fleet/web/crypto.js';
import { createWebObserver, purgeWebPayloads } from '../fleet/web/observer.js';
import { createConsole, jst } from '../fleet/console.js';

const DAY=86400000,KEY='a1'.repeat(32),ISSUER='https://synthetic.cloudflareaccess.com';
const base64=value=>Buffer.from(JSON.stringify(value)).toString('base64url');
const jwtKeys=crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']).then(async pair=>({pair,jwk:{...await crypto.subtle.exportKey('jwk',pair.publicKey),kid:'synthetic-web-jwt',alg:'RS256'}}));
const withoutRequestId=value=>{const {request_id,...body}=value;return body;};
const status=async(response,expected)=>assert.equal(response.status,expected,JSON.stringify(await response.clone().json()));
const htmlStatus=async(response,expected)=>assert.equal(response.status,expected,await response.clone().text());

async function setup(t,{limits={},retention=DAY}={}) {
  const db=new D1({fleet:true});t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  db.sqlite.exec(readFileSync(new URL('../fleet/migrations/0012_web_observer.sql',import.meta.url),'utf8'));
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run('synthetic-realm');
  db.sqlite.exec("INSERT INTO tenants VALUES('self'); INSERT INTO installations VALUES('self','self','synthetic','Synthetic self'); INSERT INTO admin_memberships VALUES('self','https://synthetic.cloudflareaccess.com','synthetic-owner','operator_owner',1)");
  const identity={producerId:crypto.randomUUID(),keyId:crypto.randomUUID(),secret:KEY};
  const assetId=crypto.randomUUID(),env={...fleetEnv(db),CUSTOMER_ENABLED:'true',WEB_ENABLED:'true',WEB_HOST:'web.synthetic.invalid',WEB_ASSET_ID:assetId,WEB_AUDIENCE:'sdc:web:synthetic',WEB_KEYRING_REVISION:'synthetic-keyring-1',REALM_EPOCH:'synthetic-realm',WEB_KEYS_JSON:JSON.stringify({[identity.keyId]:KEY})};
  const keys=await jwtKeys;
  const x={db,env,identity,assetId,now:()=>now,advance:ms=>{now+=ms;}};
  x.seedTenant=(tenant,installation,environment='synthetic')=>{
    db.sqlite.prepare('INSERT INTO tenants VALUES(?)').run(tenant);db.sqlite.prepare('INSERT INTO installations VALUES(?,?,?,?)').run(tenant,installation,environment,'Synthetic customer');
    db.sqlite.prepare(`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
      VALUES(?,'active','sdc-customer-monitoring-v1','version-process-status-only',?,?,'synthetic-admin','synthetic-window','synthetic-notify','synthetic-incident','synthetic-stop','synthetic-return','synthetic-backup',0,?,?)`).run(tenant,NOW-1000,NOW+30*DAY,NOW,NOW);
  };
  x.seedAsset=(changes={})=>{
    const a={tenant_id:'self',asset_id:assetId,installation_id:'self',environment:'synthetic',app_id:'synthetic.app.v1',boundary_id:'synthetic.access.v1',host:'app.synthetic.invalid',deployment_sha256:'d4'.repeat(32),state:'active',policy_epoch:1,realm_epoch:env.REALM_EPOCH,not_before:NOW-DAY,expires_at:NOW+30*DAY,minute_limit:100,day_limit:1000,request_minute_limit:1000,request_day_limit:10000,query_minute_limit:100,retention_ms:retention,...limits,...changes};
    db.sqlite.prepare(`INSERT INTO web_assets(tenant_id,asset_id,installation_id,environment,app_id,boundary_id,host,deployment_sha256,state,policy_epoch,realm_epoch,not_before,expires_at,minute_limit,day_limit,request_minute_limit,request_day_limit,query_minute_limit,retention_ms)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(a.tenant_id,a.asset_id,a.installation_id,a.environment,a.app_id,a.boundary_id,a.host,a.deployment_sha256,a.state,a.policy_epoch,a.realm_epoch,a.not_before,a.expires_at,a.minute_limit,a.day_limit,a.request_minute_limit,a.request_day_limit,a.query_minute_limit,a.retention_ms);return a;
  };
  x.seedProducer=({producerId=crypto.randomUUID(),keyId=crypto.randomUUID(),secret=KEY,tenant='self',asset=assetId,source='application',coverage='unknown'}={})=>{
    db.sqlite.prepare(`INSERT INTO web_producers(tenant_id,producer_id,asset_id,source_kind,max_coverage,state,producer_epoch,asset_policy_epoch,not_before,expires_at) VALUES(?,?,?,?,?,'active',1,1,?,?)`).run(tenant,producerId,asset,source,coverage,NOW-DAY,NOW+30*DAY);
    db.sqlite.prepare(`INSERT INTO web_credentials(tenant_id,producer_id,key_id,state,credential_epoch,realm_epoch,keyring_revision,not_before,expires_at) VALUES(?,?,?,'active',1,?,?,?,?)`).run(tenant,producerId,keyId,env.REALM_EPOCH,env.WEB_KEYRING_REVISION,NOW-DAY,NOW+30*DAY);
    env.WEB_KEYS_JSON=JSON.stringify({...JSON.parse(env.WEB_KEYS_JSON),[keyId]:secret});return {producerId,keyId,secret};
  };
  x.seedGrant=({tenant='self',asset=assetId,subject='synthetic-owner',policy=1,tenantPolicy=null}={})=>{
    const grant=crypto.randomUUID();db.sqlite.prepare(`INSERT INTO web_asset_grants(tenant_id,grant_id,asset_id,issuer,subject,permission,realm_epoch,asset_policy_epoch,tenant_policy_epoch,not_before,expires_at) VALUES(?,?,?,?,?,'web.read',?,?,?,?,?)`).run(tenant,grant,asset,ISSUER,subject,env.REALM_EPOCH,policy,tenantPolicy,NOW-DAY,NOW+30*DAY);return grant;
  };
  x.asset=x.seedAsset();x.seedProducer(identity);x.grantId=x.seedGrant();
  x.event=(changes={})=>({schema_version:'sdc.web.observation.v1',event_id:crypto.randomUUID(),tenant:'self',installation:'self',asset_id:assetId,environment:'synthetic',app_id:x.asset.app_id,boundary_id:x.asset.boundary_id,source_kind:'application',kind:'app.membership_denied',code:'CLINICAL_ACCESS_REQUIRED',route_class:'browser',coverage:'unknown',observed_at:now,count:1,...changes});
  x.request=async(body=x.event(),{raw:bodyBytes,producer=identity,nonce=crypto.randomUUID().replaceAll('-',''),time=String(Math.floor(now/1000)),path='/v2/web/observations',host=env.WEB_HOST,method='POST',headers={},audience=env.WEB_AUDIENCE}={})=>{
    const raw=bodyBytes??JSON.stringify(body),hash=await digest(raw);
    return new Request('https://'+host+path,{method,headers:{'content-type':'application/json','x-sdc-web-producer':producer.producerId,'x-sdc-web-key-id':producer.keyId,'x-sdc-web-time':time,'x-sdc-web-nonce':nonce,'x-sdc-web-signature':await hmac(producer.secret,webCanonical(audience,path,producer.producerId,producer.keyId,time,nonce,hash)),...headers},...(method==='POST'?{body:raw}:{})});
  };
  x.token=async(changes={})=>{
    const text=base64({alg:'RS256',kid:keys.jwk.kid})+'.'+base64({iss:ISSUER,sub:'synthetic-owner',aud:[env.ACCESS_AUDIENCE],exp:Math.floor(now/1000)+3600,nbf:Math.floor(now/1000)-1,...changes});
    const sig=await crypto.subtle.sign('RSASSA-PKCS1-v1_5',keys.pair.privateKey,new TextEncoder().encode(text));return text+'.'+Buffer.from(sig).toString('base64url');
  };
  const fetcher=async url=>{assert.equal(url,ISSUER+'/cdn-cgi/access/certs');return Response.json({keys:[keys.jwk]});};
  x.worker=createWebObserver(()=>now,{fetcher});x.send=async(body=x.event(),opts={})=>x.worker.fetch(await x.request(body,opts),env);
  const console=createConsole(()=>now,fetcher);
  x.view=async({path='/web/observations',method='GET',host=env.CONSOLE_HOST,claims={},headers={},jwt}={})=>console.fetch(new Request('https://'+host+path,{method,headers:{'cf-access-jwt-assertion':jwt??await x.token(claims),...headers}}),env);
  x.query=async({body={schema_version:'sdc.web.v1',query_id:crypto.randomUUID(),limit:100,before:null},raw,claims={},headers={},jwt,path='/admin/v1/web/observations/query'}={})=>x.worker.fetch(new Request('https://'+env.WEB_HOST+path,{method:'POST',body:raw??JSON.stringify(body),headers:{'content-type':'application/json',origin:'https://'+env.WEB_HOST,'cf-access-jwt-assertion':jwt??await x.token(claims),...headers}}),env);
  x.row=id=>db.sqlite.prepare('SELECT * FROM web_observations WHERE event_id=?').get(id);
  x.count=table=>db.sqlite.prepare('SELECT COUNT(*) AS n FROM '+table).get().n;
  x.usage=period=>db.sqlite.prepare('SELECT COALESCE(SUM(count),0) AS n FROM web_admission_usage WHERE asset_id=? AND period=?').get(assetId,period).n;
  return x;
}

test('R6 stores one observation receipt and fixed audit without R0 device heartbeat or Fleet admission side effects',async t=>{
  const x=await setup(t),event=x.event(),r=await x.send(event);await status(r,200);const data=await r.json(),row=x.row(event.event_id);
  assert.equal(data.schema_version,'sdc.web.receipt.v1');assert.equal(data.event_id,event.event_id);assert.equal(data.body_hash,await digest(JSON.stringify(event)));assert.equal(data.receipt_id,row.receipt_id);assert.equal(row.received_at,NOW);assert.equal(row.expires_at,NOW+DAY);assert.deepEqual(JSON.parse(row.payload),event);
  assert.equal(r.headers.get('cache-control'),'no-store');assert.equal(x.count('web_nonces'),1);assert.equal(x.count('web_observations'),1);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM audit_events WHERE action='WEB_OBSERVATION_RECEIVED'").get().n,1);
  for(const table of ['devices','device_credentials','ingest_receipts','nonces','admission_usage','heartbeat_transitions'])assert.equal(x.count(table),0,table);
  assert.equal(x.db.sqlite.prepare("SELECT name FROM sqlite_master WHERE name IN ('events','leases','telemetry_outbox')").all().length,0);
});

test('R6 requires explicit enablement fixed configuration and a registered asset',async t=>{
  const x=await setup(t);delete x.env.WEB_ENABLED;await status(await x.send(),403);x.env.WEB_ENABLED='true';
  const audience=x.env.WEB_AUDIENCE;delete x.env.WEB_AUDIENCE;await status(await x.send(),503);x.env.WEB_AUDIENCE=audience;
  x.env.WEB_ASSET_ID=crypto.randomUUID();await status(await x.send(),403);assert.equal(x.count('web_observations'),0);
});

test('R6 refuses foreign host path query nonPOST and Range instead of exposing alternate ingress',async t=>{
  const x=await setup(t);
  for(const opts of [{host:'other.synthetic.invalid'},{path:'/v2/heartbeats'},{path:'/v2/web/observations?synthetic=1'},{method:'GET'},{headers:{range:'bytes=0-10'}}])assert.notEqual((await x.send(x.event(),opts)).status,200);
  assert.equal(x.count('web_observations'),0);assert.equal(x.count('web_nonces'),0);
});

test('R6 ingress enforces strict 16KiB JSON media encoding UTF8 duplicates and closed fields before persistence',async t=>{
  const x=await setup(t),event=x.event(),text=JSON.stringify(event);
  for(const opts of [{headers:{'content-type':'text/plain'}},{headers:{'content-encoding':'gzip'}},{raw:' '.repeat(16385)},{raw:new Uint8Array([255])},{raw:text.replace('{','{"count":1,')},{raw:'\ufeff'+text}])assert.notEqual((await x.send(event,opts)).status,200);
  await status(await x.send({...event,patient_id:'synthetic-not-collected'}),400);
  const body={schema_version:'sdc.web.v1',query_id:crypto.randomUUID(),limit:100,before:null};assert.notEqual((await x.query({body,raw:'\ufeff'+JSON.stringify(body)})).status,200);
  assert.equal(x.count('web_observations'),0);
});

test('R6 rejects caller scope kind and capability claims that differ from current producer registration',async t=>{
  const x=await setup(t);
  for(const changes of [{tenant:'tenant-other'},{installation:'installation-other'},{asset_id:crypto.randomUUID()},{environment:'other'},{app_id:'synthetic.other.v1'},{boundary_id:'synthetic.other.v1'},{coverage:'complete'},{source_kind:'access_edge',kind:'access.auth_denied',code:'ACCESS_DENIED'}])await status(await x.send(x.event(changes)),403);
  await status(await x.send(x.event({kind:'auth_failure',code:'AUTH_REQUIRED'})),400);assert.equal(x.count('web_observations'),0);
});

test('R6 identical event bytes return the original receipt without renewing payload expiry or new-event usage',async t=>{
  const x=await setup(t),event=x.event();const first=await(await x.send(event)).json();x.advance(1000);const second=await(await x.send(event)).json();
  assert.deepEqual(withoutRequestId(second),withoutRequestId(first));assert.notEqual(second.request_id,first.request_id);assert.equal(x.row(event.event_id).expires_at,NOW+DAY);
  assert.equal(x.usage('minute'),1);assert.equal(x.usage('day'),1);assert.equal(x.usage('request_minute'),2);assert.equal(x.count('web_observations'),1);
});

test('R6 same event ID with semantic or whitespace byte changes conflicts and never replaces the stored payload',async t=>{
  const x=await setup(t),event=x.event();await status(await x.send(event),200);const row=x.row(event.event_id);
  for(const [body,opts]of [[{...event,kind:'app.auth_required',code:'AUTH_REQUIRED'},{}],[event,{raw:JSON.stringify(event,null,2)}]]){const r=await x.send(body,opts);await status(r,409);assert.equal((await r.json()).code,'WEB_EVENT_CONFLICT');}
  assert.deepEqual(x.row(event.event_id),row);assert.equal(x.usage('request_minute'),1);
});

test('R6 event identity is fixed across producers of the same asset',async t=>{
  const x=await setup(t),other=x.seedProducer(),event=x.event();await status(await x.send(event),200);
  const r=await x.send(event,{producer:other});await status(r,409);assert.equal((await r.json()).code,'WEB_EVENT_CONFLICT');assert.equal(x.row(event.event_id).producer_id,x.identity.producerId);assert.equal(x.count('web_observations'),1);
});

test('R6 lost commit ACK is reconciled by a retry into one unchanged receipt and one new-event reservation',async t=>{
  const x=await setup(t),event=x.event();x.db.afterCommit=()=>{throw new Error('SYNTHETIC_ACK_LOSS');};await status(await x.send(event),503);
  const saved=x.row(event.event_id);assert.ok(saved);const r=await x.send(event);await status(r,200);const receipt=await r.json();assert.equal(receipt.receipt_id,saved.receipt_id);assert.equal(receipt.expires_at,saved.expires_at);
  assert.equal(x.count('web_observations'),1);assert.equal(x.usage('minute'),1);assert.equal(x.usage('request_minute'),2);
});

test('R6 concurrent identical IDs converge to one receipt and count both accepted request attempts',async t=>{
  const x=await setup(t),event=x.event();let second;
  x.db.beforeBatch=async()=>{second=await x.send(event);};const first=await x.send(event);await status(first,200);await status(second,200);
  assert.deepEqual(withoutRequestId(await first.json()),withoutRequestId(await second.json()));assert.equal(x.count('web_observations'),1);assert.equal(x.usage('minute'),1);assert.equal(x.usage('request_minute'),2);
});

test('R6 concurrent distinct events compete atomically for the final shared event slot without partial persistence',async t=>{
  const x=await setup(t,{limits:{minute_limit:1,day_limit:1}}),outer=x.event(),inner=x.event();let winner;
  x.db.beforeBatch=async()=>{winner=await x.send(inner);};const loser=await x.send(outer);await status(winner,200);await status(loser,429);assert.equal((await loser.json()).code,'WEB_EVENT_LIMIT');
  assert.equal(x.row(outer.event_id),undefined);assert.ok(x.row(inner.event_id));assert.equal(x.count('web_nonces'),1);assert.equal(x.usage('minute'),1);assert.equal(x.usage('request_minute'),1);
});

test('R6 new-event budget is summed across producers while a known duplicate still obtains its receipt',async t=>{
  const x=await setup(t,{limits:{minute_limit:2,day_limit:2}}),other=x.seedProducer(),event=x.event();await status(await x.send(event),200);await status(await x.send(x.event(),{producer:other}),200);
  await status(await x.send(x.event()),429);await status(await x.send(event),200);assert.equal(x.usage('minute'),2);assert.equal(x.usage('day'),2);assert.equal(x.usage('request_minute'),3);
});

test('R6 request budgets count duplicate attempts independently of new-event budgets',async t=>{
  for(const limits of [{request_minute_limit:2},{request_day_limit:2}]) {
    const x=await setup(t,{limits}),event=x.event();await status(await x.send(event),200);await status(await x.send(event),200);
    const r=await x.send(event);await status(r,429);assert.equal((await r.json()).code,'WEB_REQUEST_LIMIT');assert.equal(x.usage('minute'),1);assert.equal(x.usage('request_minute'),2);assert.equal(x.usage('request_day'),2);
  }
});

test('R6 admission uses server minute and UTC-day buckets rather than caller observation timestamps',async t=>{
  const x=await setup(t,{limits:{minute_limit:1,day_limit:2}});await status(await x.send(x.event({observed_at:NOW-6*DAY})),200);await status(await x.send(x.event()),429);
  x.advance(60000);await status(await x.send(x.event({observed_at:NOW-5*DAY})),200);
  const usage=x.db.sqlite.prepare("SELECT period,bucket,count FROM web_admission_usage WHERE period IN ('minute','day') ORDER BY period,bucket").all();
  assert.deepEqual(usage.map(row=>({...row})),[{period:'day',bucket:Math.floor(NOW/DAY),count:2},{period:'minute',bucket:Math.floor(NOW/60000),count:1},{period:'minute',bucket:Math.floor((NOW+60000)/60000),count:1}]);
});

test('R6 nonce binds exact signed bytes and timestamp and remains valid through the full skew window',async t=>{
  const x=await setup(t),event=x.event(),nonce=crypto.randomUUID().replaceAll('-',''),time=String(NOW/1000);await status(await x.send(event,{nonce,time}),200);
  for(const [body,opts]of [[x.event(),{nonce,time}],[event,{nonce,time:String(NOW/1000+1)}]]){const r=await x.send(body,opts);await status(r,401);assert.equal((await r.json()).code,'WEB_NONCE_REUSED');}
  await status(await x.send(event,{nonce,time}),200);assert.equal(x.db.sqlite.prepare('SELECT expires_at FROM web_nonces WHERE nonce=?').get(nonce).expires_at,NOW+601000);assert.equal(x.count('web_observations'),1);
});

test('R6 current asset producer credential realm revisions and expiry are rechecked inside the receiving batch',async t=>{
  const changes=[
    db=>db.sqlite.exec("UPDATE web_assets SET state='suspended'"),db=>db.sqlite.exec("UPDATE web_producers SET state='revoked'"),db=>db.sqlite.exec("UPDATE web_credentials SET state='revoked'"),
    db=>db.sqlite.exec('UPDATE realm_settings SET quarantine=1'),db=>db.sqlite.exec('UPDATE web_assets SET policy_epoch=policy_epoch+1'),db=>db.sqlite.exec('UPDATE web_producers SET producer_epoch=producer_epoch+1'),
    db=>db.sqlite.exec('UPDATE web_credentials SET credential_epoch=credential_epoch+1'),
    db=>db.sqlite.prepare('UPDATE web_assets SET expires_at=?').run(NOW),db=>db.sqlite.prepare('UPDATE web_producers SET expires_at=?').run(NOW),db=>db.sqlite.prepare('UPDATE web_credentials SET expires_at=?').run(NOW),
    db=>db.sqlite.exec("UPDATE web_assets SET deployment_sha256='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'"),db=>db.sqlite.exec("UPDATE web_producers SET max_coverage='sampled'")
  ];
  for(const change of changes){const x=await setup(t);x.db.beforeBatch=()=>change(x.db);const r=await x.send();await status(r,403);assert.equal(x.count('web_observations'),0);assert.equal(x.count('web_nonces'),0);assert.equal(x.usage('request_minute'),0);}
});

test('R6 signature or observation time crossing its deadline before commit leaves no receipt',async t=>{
  const x=await setup(t);x.db.beforeBatch=()=>x.advance(301000);await status(await x.send(),401);assert.equal(x.count('web_observations'),0);
  const y=await setup(t),event=y.event({observed_at:NOW-7*DAY});y.db.beforeBatch=()=>y.advance(1000);assert.notEqual((await y.send(event)).status,200);assert.equal(y.count('web_observations'),0);assert.equal(y.count('web_nonces'),0);
});

test('R6 storage or audit failure rolls back nonce observation quota and commit before a safe retry',async t=>{
  for(const failSQL of [/INSERT INTO web_admission_usage/,/INSERT INTO audit_events/]){
    const x=await setup(t),event=x.event();x.db.failSQL=failSQL;await status(await x.send(event),503);
    for(const table of ['web_observations','web_nonces','web_admission_usage','request_commits','audit_events'])assert.equal(x.count(table),0,table);
    await status(await x.send(event),200);assert.equal(x.count('web_observations'),1);
  }
});

test('R6 unknown producers credentials and absent keyring entries never borrow another credential',async t=>{
  const x=await setup(t);await status(await x.send(x.event(),{producer:{producerId:crypto.randomUUID(),keyId:crypto.randomUUID(),secret:KEY}}),403);
  x.env.WEB_KEYS_JSON='{}';await status(await x.send(),503);x.env.WEB_KEYS_JSON=JSON.stringify({[x.identity.keyId]:KEY});
  await status(await x.send(x.event(),{producer:{...x.identity,secret:'b2'.repeat(32)}}),401);assert.equal(x.count('web_observations'),0);
});

test('R6 viewer query returns scoped observations through Access and a dedicated web.read grant',async t=>{
  const x=await setup(t),event=x.event();await status(await x.send(event),200);const r=await x.query();await status(r,200);const body=await r.json();
  assert.equal(body.schema_version,'sdc.web.v1');assert.equal(body.observations.length,1);assert.deepEqual(body.observations[0].observation,event);assert.equal(body.observations[0].producer_id,x.identity.producerId);assert.equal(r.headers.get('cache-control'),'no-store');
  assert.equal(x.usage('query_minute'),1);assert.equal(x.usage('request_minute'),1);assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM audit_events WHERE action='WEB_OBSERVATIONS_READ'").get().n,1);
});

test('R6 query rejects wrong Origin and missing invalid wrong-audience or expired Access JWTs',async t=>{
  const x=await setup(t);
  for(const opts of [{headers:{origin:'https://other.synthetic.invalid'}},{jwt:''},{jwt:'invalid'},{claims:{aud:['other-app']}},{claims:{iss:'https://other.cloudflareaccess.com'}},{claims:{exp:NOW/1000}},{claims:{nbf:NOW/1000+1}}])assert.notEqual((await x.query(opts)).status,200);
  assert.equal(x.usage('query_minute'),0);
});

test('R6 owner membership and Fleet or support grants alone never replace dedicated web.read permission',async t=>{
  const x=await setup(t);x.db.sqlite.exec('DELETE FROM web_asset_grants');
  x.db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at) VALUES('self',?,?,'synthetic-owner','self','synthetic','installation',NULL,'support.read',1,?,?,?,?)`).run(crypto.randomUUID(),ISSUER,x.env.REALM_EPOCH,NOW-1000,NOW+DAY,NOW);
  await status(await x.query(),403);x.seedGrant();x.db.sqlite.exec('UPDATE admin_memberships SET active=0');await status(await x.query(),403);assert.equal(x.usage('query_minute'),0);
});

test('R6 viewer grants cannot cross a different asset tenant environment or policy generation',async t=>{
  const x=await setup(t),otherAsset=crypto.randomUUID();x.seedAsset({asset_id:otherAsset,app_id:'synthetic.other.v1'});x.env.WEB_ASSET_ID=otherAsset;await status(await x.query(),403);
  x.seedTenant('tenant-b','installation-b','other');x.db.sqlite.prepare("INSERT INTO admin_memberships VALUES('tenant-b',?,'synthetic-owner','tenant_admin',1)").run(ISSUER);
  const customerAsset=crypto.randomUUID();x.seedAsset({tenant_id:'tenant-b',installation_id:'installation-b',environment:'other',asset_id:customerAsset});x.env.WEB_ASSET_ID=customerAsset;await status(await x.query(),403);
  x.seedGrant({tenant:'tenant-b',asset:customerAsset,tenantPolicy:1});await status(await x.query(),200);
  x.db.sqlite.exec("UPDATE tenant_contracts SET policy_epoch=policy_epoch+1 WHERE tenant_id='tenant-b'");await status(await x.query(),403);
});

test('R6 query rechecks membership grant realm asset and selected payload expiry after its initial read',async t=>{
  for(const change of ['membership','grant','realm','asset','jwt','payload']) {
    const x=await setup(t,{retention:1000});await status(await x.send(),200);
    x.db.beforeBatch=()=>{
      if(change==='membership')x.db.sqlite.exec('UPDATE admin_memberships SET active=0');if(change==='grant')x.db.sqlite.prepare('UPDATE web_asset_grants SET revoked_at=?').run(NOW);
      if(change==='realm')x.db.sqlite.exec('UPDATE realm_settings SET quarantine=1');if(change==='asset')x.db.sqlite.exec('UPDATE web_assets SET policy_epoch=policy_epoch+1');if(change==='jwt')x.advance(3601000);if(change==='payload')x.advance(1000);
    };
    const r=await x.query();assert.notEqual(r.status,200,change);assert.equal((await r.json()).observations,undefined,change);assert.equal(x.usage('query_minute'),0,change);
  }
});

test('R6 query budget is distinct from ingest budgets and summed across all viewers of the asset',async t=>{
  const x=await setup(t,{limits:{query_minute_limit:1}});await status(await x.send(),200);await status(await x.query(),200);
  x.db.sqlite.prepare("INSERT INTO admin_memberships VALUES('self',?,'synthetic-second','auditor',1)").run(ISSUER);x.seedGrant({subject:'synthetic-second'});
  const r=await x.query({claims:{sub:'synthetic-second'}});await status(r,429);assert.equal((await r.json()).code,'WEB_QUERY_LIMIT');await status(await x.send(),200);assert.equal(x.usage('query_minute'),1);assert.equal(x.usage('minute'),2);
});

test('R6 query cursor is bounded stable and lexicographic over server received time and event ID',async t=>{
  const x=await setup(t),ids=['00000001-0001-4001-8001-000000000001','00000002-0002-4002-8002-000000000002','00000003-0003-4003-8003-000000000003'];
  for(const event_id of ids)await status(await x.send(x.event({event_id})),200);
  const body={schema_version:'sdc.web.v1',query_id:crypto.randomUUID(),limit:2,before:null},first=await(await x.query({body})).json();assert.deepEqual(first.observations.map(row=>row.receipt.event_id),[ids[2],ids[1]]);
  const last=first.observations.at(-1).receipt,second=await(await x.query({body:{...body,query_id:crypto.randomUUID(),before:{received_at:last.received_at,event_id:last.event_id}}})).json();assert.deepEqual(second.observations.map(row=>row.receipt.event_id),[ids[0]]);
  await status(await x.query({body:{...body,limit:101}}),400);
});

test('R6 expired payloads are unreadable before cleanup and purge plus duplicate cannot resurrect or renew content',async t=>{
  const x=await setup(t,{retention:1000}),event=x.event();const receipt=await(await x.send(event)).json();x.advance(1000);
  assert.equal((await(await x.query()).json()).observations.length,0);assert.notEqual(x.row(event.event_id).payload,null);
  await purgeWebPayloads(x.env,x.now);assert.equal(x.row(event.event_id).payload,null);assert.equal(x.row(event.event_id).receipt_id,receipt.receipt_id);
  const retry=await x.send(event);await status(retry,200);assert.deepEqual(withoutRequestId(await retry.json()),withoutRequestId(receipt));assert.equal(x.row(event.event_id).payload,null);assert.equal(x.row(event.event_id).expires_at,NOW+1000);assert.equal(x.usage('minute'),1);
  const y=await setup(t),later=y.event();await status(await y.send(later),200);y.db.sqlite.exec('UPDATE web_assets SET retention_ms=1000');y.advance(1000);assert.equal((await(await y.query()).json()).observations.length,0);await purgeWebPayloads(y.env,y.now);assert.equal(y.row(later.event_id).payload,null);
});

test('R6 SQL identity and tombstone guards forbid raw replacement receipt renewal deletion or payload resurrection',async t=>{
  const x=await setup(t),event=x.event();await status(await x.send(event),200);const original=x.row(event.event_id);
  for(const [field,value]of Object.entries({event_id:crypto.randomUUID(),producer_id:crypto.randomUUID(),body_hash:'b2'.repeat(32),receipt_id:crypto.randomUUID(),ingest_request_id:crypto.randomUUID(),source_kind:'access_edge',coverage:'complete',observed_at:NOW-1,received_at:NOW+1,expires_at:NOW+2*DAY,payload:'{"synthetic":"replacement"}'}))assert.throws(()=>x.db.sqlite.prepare('UPDATE web_observations SET '+field+'=? WHERE event_id=?').run(value,event.event_id),/WEB_OBSERVATION_IMMUTABLE/);
  assert.throws(()=>x.db.sqlite.prepare('DELETE FROM web_observations WHERE event_id=?').run(event.event_id),/WEB_TOMBSTONE_RETAINED/);assert.deepEqual(x.row(event.event_id),original);
  x.db.sqlite.prepare('UPDATE web_observations SET payload=NULL WHERE event_id=?').run(event.event_id);assert.throws(()=>x.db.sqlite.prepare('UPDATE web_observations SET payload=? WHERE event_id=?').run(original.payload,event.event_id),/WEB_OBSERVATION_IMMUTABLE/);
});

test('R6 draft assets deny collection and complete Access coverage remains only a registered producer assertion',async t=>{
  const x=await setup(t);x.db.sqlite.exec("UPDATE web_assets SET state='draft'");await status(await x.send(),403);x.db.sqlite.exec("UPDATE web_assets SET state='active'");
  await status(await x.send(x.event({coverage:'complete'})),403);const edge=x.seedProducer({source:'access_edge',coverage:'complete'});
  const event=x.event({source_kind:'access_edge',kind:'access.auth_unknown',code:'ACCESS_UNKNOWN',coverage:'complete'});await status(await x.send(event,{producer:edge}),200);
  const body=await(await x.query()).json();assert.equal(body.observations[0].observation.coverage,'complete');assert.equal(body.observations[0].observation.kind,'access.auth_unknown');assert.equal(body.observations[0].observation.count,1);
});

test('R6 registry identities epochs revocations and tombstones prevent reassignment or credential and grant resurrection',async t=>{
  const x=await setup(t);
  for(const [field,value]of Object.entries({tenant_id:'other',asset_id:crypto.randomUUID(),installation_id:'other',environment:'other',app_id:'synthetic.other.v1',boundary_id:'synthetic.other.v1',host:'other.synthetic.invalid',policy_epoch:0}))assert.throws(()=>x.db.sqlite.prepare('UPDATE web_assets SET '+field+'=?').run(value),/WEB_ASSET_IDENTITY/);
  x.db.sqlite.exec("UPDATE web_assets SET state='suspended'");assert.throws(()=>x.db.sqlite.exec("UPDATE web_assets SET state='active'"),/WEB_ASSET_IDENTITY/);
  x.db.sqlite.exec("UPDATE web_assets SET state='active',policy_epoch=policy_epoch+1");x.db.sqlite.exec("UPDATE web_assets SET state='revoked'");assert.throws(()=>x.db.sqlite.exec("UPDATE web_assets SET state='active',policy_epoch=policy_epoch+1"),/WEB_ASSET_IDENTITY/);
  for(const [field,value]of Object.entries({tenant_id:'other',producer_id:crypto.randomUUID(),asset_id:crypto.randomUUID(),source_kind:'access_edge',producer_epoch:0}))assert.throws(()=>x.db.sqlite.prepare('UPDATE web_producers SET '+field+'=?').run(value),/WEB_PRODUCER_IDENTITY/);
  x.db.sqlite.exec("UPDATE web_producers SET state='revoked'");assert.throws(()=>x.db.sqlite.exec("UPDATE web_producers SET state='active'"),/WEB_PRODUCER_IDENTITY/);
  for(const [field,value]of Object.entries({tenant_id:'other',producer_id:crypto.randomUUID(),key_id:crypto.randomUUID(),realm_epoch:'synthetic-old-realm',keyring_revision:'synthetic-old-keyring',credential_epoch:0}))assert.throws(()=>x.db.sqlite.prepare('UPDATE web_credentials SET '+field+'=?').run(value),/WEB_CREDENTIAL_IDENTITY/);
  x.db.sqlite.exec("UPDATE web_credentials SET state='revoked'");assert.throws(()=>x.db.sqlite.exec("UPDATE web_credentials SET state='active'"),/WEB_CREDENTIAL_IDENTITY/);
  for(const [field,value]of Object.entries({tenant_id:'other',grant_id:crypto.randomUUID(),asset_id:crypto.randomUUID(),issuer:'https://other.cloudflareaccess.com',subject:'synthetic-other',realm_epoch:'synthetic-old-realm',asset_policy_epoch:2,tenant_policy_epoch:1}))assert.throws(()=>x.db.sqlite.prepare('UPDATE web_asset_grants SET '+field+'=?').run(value),/WEB_GRANT_IDENTITY/);
  x.db.sqlite.prepare('UPDATE web_asset_grants SET revoked_at=?').run(NOW);assert.throws(()=>x.db.sqlite.exec('UPDATE web_asset_grants SET revoked_at=NULL'),/WEB_GRANT_IDENTITY/);
  for(const [table,message]of [['web_assets','WEB_ASSET_RETAINED'],['web_producers','WEB_PRODUCER_RETAINED'],['web_credentials','WEB_CREDENTIAL_RETAINED']])assert.throws(()=>x.db.sqlite.exec('DELETE FROM '+table),new RegExp(message));
});

test('R6 Console separates application denial Access observations coverage and observed versus received time',async t=>{
  const x=await setup(t),sampled=x.seedProducer({coverage:'sampled'}),edge=x.seedProducer({source:'access_edge',coverage:'complete'});
  for(const [event,producer]of [[x.event({observed_at:NOW-60000}),x.identity],
    [x.event({kind:'app.permission_denied',code:'INSUFFICIENT_PERMISSION',coverage:'sampled',observed_at:NOW-30000}),sampled],
    [x.event({source_kind:'access_edge',kind:'access.auth_allowed',code:'ACCESS_ALLOWED',coverage:'complete',observed_at:NOW-1000}),edge]])await status(await x.send(event,{producer}),200);
  const r=await x.view();await htmlStatus(r,200);const html=await r.text();
  for(const value of ['アプリの所属権限を拒否','アプリの操作権限を拒否','Access の認証を許可','CLINICAL_ACCESS_REQUIRED','INSUFFICIENT_PERMISSION','ACCESS_ALLOWED','<code>application</code>','<code>access_edge</code>','<code>unknown</code>','<code>sampled</code>','<code>complete</code>','観測時刻（送信元）','受信時刻（中央）',jst(NOW-60000),jst(NOW)])assert.ok(html.includes(value),value);
  assert.match(html,/Accessの認証許可は、アプリでの操作許可を意味しません/);assert.match(html,/completeも中央が全件取得を証明したものではありません/);
  assert.equal(r.headers.get('cache-control'),'no-store');assert.match(r.headers.get('content-type'),/^text\/html/);assert.equal(r.headers.get('referrer-policy'),'no-referrer');
  const nonce=/<style nonce="([^"]+)">/.exec(html)[1],csp=r.headers.get('content-security-policy');
  for(const directive of [`script-src 'nonce-${nonce}'`,`style-src 'nonce-${nonce}'`,"default-src 'none'","frame-ancestors 'none'"])assert.ok(csp.includes(directive));
  assert.equal(x.usage('query_minute'),1);assert.equal(x.usage('request_minute'),3);assert.equal(x.count('admission_usage'),0);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM audit_events WHERE action='WEB_OBSERVATIONS_READ'").get().n,1);
});

test('R6 Console empty view makes no zero-attack or full-success claim',async t=>{
  const x=await setup(t),r=await x.view();await htmlStatus(r,200);const html=await r.text();
  assert.match(html,/表示できる観測はありません/);assert.match(html,/攻撃ゼロ・全件成功を意味しません/);assert.match(html,/最新100件まで/);
  assert.equal(html.includes('<tbody>'),false);assert.equal(x.usage('query_minute'),1);
});

test('R6 Console requires explicit Web enablement a fixed existing asset and matching self environment',async t=>{
  const x=await setup(t);delete x.env.WEB_ENABLED;await htmlStatus(await x.view(),403);
  const disabled=await x.view({path:'/'});await htmlStatus(disabled,200);assert.equal((await disabled.text()).includes('href="/web/observations"'),false);
  x.env.WEB_ENABLED='true';const enabled=await x.view({path:'/'});await htmlStatus(enabled,200);assert.ok((await enabled.text()).includes('href="/web/observations"'));
  x.env.WEB_ASSET_ID=crypto.randomUUID();await htmlStatus(await x.view(),403);x.env.WEB_ASSET_ID=x.assetId;
  x.env.ENVIRONMENT='other';await htmlStatus(await x.view(),403);assert.equal(x.usage('query_minute'),0);
});

test('R6 Console web.read is independent of Fleet and support authority and still requires active membership',async t=>{
  const x=await setup(t);x.db.sqlite.exec("UPDATE admin_memberships SET role='auditor'");
  await htmlStatus(await x.view(),200);await htmlStatus(await x.view({path:'/'}),403);
  x.db.sqlite.exec('DELETE FROM web_asset_grants');
  for(const permission of ['fleet.read','support.read'])x.db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at) VALUES('self',?,?,'synthetic-owner','self','synthetic','installation',NULL,?,1,?,?,?,?)`).run(crypto.randomUUID(),ISSUER,permission,x.env.REALM_EPOCH,NOW-1000,NOW+DAY,NOW);
  await htmlStatus(await x.view(),403);x.seedGrant();x.db.sqlite.exec('UPDATE admin_memberships SET active=0');await htmlStatus(await x.view(),403);
  assert.equal(x.usage('query_minute'),1);
});

test('R6 Console authenticates Access and refuses wrong hosts query Range and nonGET methods',async t=>{
  const x=await setup(t);
  for(const options of [{jwt:''},{jwt:'invalid'},{claims:{aud:['other-app']}},{claims:{exp:NOW/1000}},{host:'other.synthetic.invalid'},
    {path:'/web/observations?asset=other'},{headers:{range:'bytes=0-10'}},{method:'POST'},{method:'HEAD'}])assert.notEqual((await x.view(options)).status,200);
  assert.equal(x.usage('query_minute'),0);
});

function customerAsset(x,{tenant='tenant-a',installation='installation-a',environment='synthetic'}={}) {
  x.seedTenant(tenant,installation,environment);x.db.sqlite.prepare('INSERT INTO admin_memberships VALUES(?,?,?,?,1)').run(tenant,ISSUER,'synthetic-owner','auditor');
  const asset=crypto.randomUUID();x.seedAsset({tenant_id:tenant,installation_id:installation,environment,asset_id:asset});x.seedGrant({tenant,asset,tenantPolicy:1});
  x.env.WEB_ASSET_ID=asset;return {asset,path:'/tenants/'+tenant+'/'+installation+'/web/observations'};
}

test('R6 Console customer URL is bound to tenant installation and environment without requiring Fleet grants',async t=>{
  const x=await setup(t),customer=customerAsset(x),producer=x.seedProducer({tenant:'tenant-a',asset:customer.asset});
  await status(await x.send(x.event({tenant:'tenant-a',installation:'installation-a',asset_id:customer.asset}),{producer}),200);
  const r=await x.view({path:customer.path});await htmlStatus(r,200);assert.match(await r.text(),/CLINICAL_ACCESS_REQUIRED/);
  await htmlStatus(await x.view(),403);await htmlStatus(await x.view({path:'/tenants/tenant-a/installation-a/'}),403);
  x.db.sqlite.prepare('INSERT INTO installations VALUES(?,?,?,?)').run('tenant-a','installation-other','synthetic','Synthetic other installation');
  await htmlStatus(await x.view({path:'/tenants/tenant-a/installation-other/web/observations'}),403);
  x.seedTenant('tenant-b','installation-b');x.db.sqlite.prepare('INSERT INTO admin_memberships VALUES(?,?,?,?,1)').run('tenant-b',ISSUER,'synthetic-owner','tenant_admin');
  await htmlStatus(await x.view({path:'/tenants/tenant-b/installation-b/web/observations'}),403);
  x.env.ENVIRONMENT='other';await htmlStatus(await x.view({path:customer.path}),403);
  assert.equal(x.db.sqlite.prepare("SELECT SUM(count) n FROM web_admission_usage WHERE asset_id=? AND period='query_minute'").get(customer.asset).n,1);
});

test('R6 Console shares current membership grant realm asset and Access-expiry checks at commit',async t=>{
  for(const change of ['membership','grant','realm','asset','grant-expiry','asset-expiry','jwt']) {
    const x=await setup(t);await status(await x.send(),200);
    x.db.beforeBatch=()=>{
      if(change==='membership')x.db.sqlite.exec('UPDATE admin_memberships SET active=0');
      if(change==='grant')x.db.sqlite.prepare('UPDATE web_asset_grants SET revoked_at=?').run(NOW);
      if(change==='realm')x.db.sqlite.exec('UPDATE realm_settings SET quarantine=1');
      if(change==='asset')x.db.sqlite.exec('UPDATE web_assets SET policy_epoch=policy_epoch+1');
      if(change==='grant-expiry')x.db.sqlite.prepare('UPDATE web_asset_grants SET expires_at=?').run(NOW);
      if(change==='asset-expiry')x.db.sqlite.prepare('UPDATE web_assets SET expires_at=?').run(NOW);
      if(change==='jwt')x.advance(3601000);
    };
    const r=await x.view();assert.notEqual(r.status,200,change);assert.equal(r.headers.get('content-type').startsWith('application/json'),true);
    assert.equal((await r.text()).includes('CLINICAL_ACCESS_REQUIRED'),false,change);assert.equal(x.usage('query_minute'),0,change);
  }
});

test('R6 Console customer contract state policy generation and consent expiry are rechecked at commit',async t=>{
  for(const change of ['state','policy','consent']) {
    const x=await setup(t),customer=customerAsset(x);
    x.db.beforeBatch=()=>{
      if(change==='state')x.db.sqlite.exec("UPDATE tenant_contracts SET state='stopping' WHERE tenant_id='tenant-a'");
      if(change==='policy')x.db.sqlite.exec("UPDATE tenant_contracts SET policy_epoch=policy_epoch+1 WHERE tenant_id='tenant-a'");
      if(change==='consent')x.db.sqlite.prepare("UPDATE tenant_contracts SET consent_expires_at=? WHERE tenant_id='tenant-a'").run(NOW);
    };
    await htmlStatus(await x.view({path:customer.path}),403);
    assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM web_admission_usage WHERE period='query_minute'").get().n,0);
  }
});

test('R6 Console hides expired and newly shortened retention payloads before cleanup runs',async t=>{
  const x=await setup(t,{retention:1000}),event=x.event();await status(await x.send(event),200);x.advance(1000);
  const expired=await x.view();await htmlStatus(expired,200);assert.equal((await expired.text()).includes('CLINICAL_ACCESS_REQUIRED'),false);assert.notEqual(x.row(event.event_id).payload,null);
  await purgeWebPayloads(x.env,x.now);const purged=await x.view();await htmlStatus(purged,200);assert.match(await purged.text(),/表示できる観測はありません/);
  const y=await setup(t),later=y.event();await status(await y.send(later),200);y.db.sqlite.exec('UPDATE web_assets SET retention_ms=1000');y.advance(1000);
  const shortened=await y.view();await htmlStatus(shortened,200);assert.equal((await shortened.text()).includes('CLINICAL_ACCESS_REQUIRED'),false);
});

test('R6 Console never renders rows whose payload expires between the read and audited commit',async t=>{
  const x=await setup(t,{retention:1000});await status(await x.send(),200);x.db.beforeBatch=()=>x.advance(1000);
  const r=await x.view();await htmlStatus(r,409);assert.equal((await r.text()).includes('CLINICAL_ACCESS_REQUIRED'),false);assert.equal(x.usage('query_minute'),0);
});

test('R6 Console and public query share the asset query budget while ingest remains independent',async t=>{
  const x=await setup(t,{limits:{query_minute_limit:2}});await status(await x.send(),200);await status(await x.query(),200);await htmlStatus(await x.view(),200);
  const limited=await x.view();await htmlStatus(limited,429);assert.equal((await limited.json()).code,'WEB_QUERY_LIMIT');await status(await x.send(),200);
  assert.equal(x.usage('query_minute'),2);assert.equal(x.usage('minute'),2);assert.equal(x.count('admission_usage'),0);
});

test('R6 Console audit failure rolls back its query budget and returns no observation content',async t=>{
  const x=await setup(t);await status(await x.send(),200);x.db.failSQL=/INSERT INTO audit_events/;
  const failed=await x.view();await htmlStatus(failed,503);assert.equal((await failed.text()).includes('CLINICAL_ACCESS_REQUIRED'),false);assert.equal(x.usage('query_minute'),0);
  await htmlStatus(await x.view(),200);assert.equal(x.usage('query_minute'),1);assert.equal(x.count('web_observations'),1);
});

test('R6 Console escapes registry metadata and provides a keyboard-accessible narrow-width table',async t=>{
  const x=await setup(t);await status(await x.send(),200);const r=await x.view();await htmlStatus(r,200);const html=await r.text();
  assert.match(html,/class="scroll" role="region" aria-label="Web観測一覧" tabindex="0"/);assert.match(html,/<caption>/);assert.equal((html.match(/<th scope="col">/g)??[]).length,6);
  assert.ok(html.includes('.scroll:focus-visible'));assert.ok(html.includes('.scroll{overflow-x:auto}'));assert.match(html,/href="\/web\/observations"/);
  // Malformed synthetic registry labels still cannot become HTML; no ingestion DTO accepts these tokens.
  const other=crypto.randomUUID(),app='<img src=x onerror="synthetic()">',boundary='"><script>synthetic()</script>';
  x.seedAsset({asset_id:other,app_id:app,boundary_id:boundary});x.seedGrant({asset:other});x.env.WEB_ASSET_ID=other;
  const escaped=await x.view();await htmlStatus(escaped,200);const safe=await escaped.text();
  assert.equal(safe.includes(app),false);assert.equal(safe.includes(boundary),false);assert.ok(safe.includes('&lt;img src=x onerror=&quot;synthetic()&quot;&gt;'));assert.ok(safe.includes('&quot;&gt;&lt;script&gt;synthetic()&lt;/script&gt;'));
});

test('R6 Console caps latest visible rows at one hundred and leaves public POST query shape unchanged',async t=>{
  const x=await setup(t);
  const insert=x.db.sqlite.prepare(`INSERT INTO web_observations(tenant_id,asset_id,producer_id,event_id,body_hash,receipt_id,ingest_request_id,source_kind,coverage,observed_at,received_at,expires_at,payload) VALUES('self',?,?,?,?,?,?,'application','unknown',?,?,?,?)`);
  for(let i=0;i<101;i++) {
    const event=x.event({observed_at:NOW-(101-i)*1000}),raw=JSON.stringify(event);
    insert.run(x.assetId,x.identity.producerId,event.event_id,await digest(raw),crypto.randomUUID(),crypto.randomUUID(),event.observed_at,event.observed_at,NOW+DAY,raw);
  }
  const r=await x.view();await htmlStatus(r,200);const html=await r.text(),body=/<tbody>([\s\S]*?)<\/tbody>/.exec(html)[1];
  assert.equal((body.match(/<tr>/g)??[]).length,100);assert.equal(body.includes(jst(NOW-101000)),false);assert.ok(body.includes(jst(NOW-1000)));
  const api=await x.query();await status(api,200);const data=await api.json();
  assert.deepEqual(Object.keys(data).sort(),['schema_version','query_id','observations','request_id'].sort());assert.equal(data.schema_version,'sdc.web.v1');assert.equal(data.observations.length,100);
  assert.deepEqual(Object.keys(data.observations[0]).sort(),['producer_id','receipt','observation'].sort());assert.equal(Object.hasOwn(data,'asset'),false);
});
