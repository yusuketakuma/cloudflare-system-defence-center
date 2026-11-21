import test from 'node:test';
import assert from 'node:assert/strict';
import { runInNewContext } from 'node:vm';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetRequest, accessFixture } from './support.js';
import { createConsole } from '../fleet/console.js';
import { createSupportBroker } from '../fleet/support/broker.js';
import { csrfToken } from '../fleet/access.js';
import { encryptKey, bytes } from '../fleet/crypto.js';
import { FleetRepository } from '../fleet/repository.js';
import { requestTenantStop, reconcileTenantStop, runRetention, quarantineRealm } from '../fleet/retention.js';
import { digest } from '../src/security.js';
import { canonical, actorRef } from '../fleet/support/contracts.js';
import { LIMITS, VERSIONS, hashArtifact, artifactSize } from '../fleet/diagnostics/contracts.js';

// Synthetic identities and fixed-code events only. No product process, remote API or real logs are used.
const DAY=86400000,ISSUER='https://synthetic.cloudflareaccess.com';
let access;
const accessKeys=()=>access??=accessFixture(fleetEnv(null),NOW);
const data=async response=>{const {request_id,...value}=await response.json();return value;};
async function ok(response,status=200) {assert.equal(response.status,status,JSON.stringify(await response.clone().json()));assert.equal(response.headers.get('cache-control'),'no-store');return data(response);}
const count=(x,table,tenant=x.s.tenant)=>x.db.sqlite.prepare(`SELECT COUNT(*) n FROM ${table} WHERE tenant_id=?`).get(tenant).n;

async function addScope(x,s,{self=s.tenant==='self'}={}) {
  const {db,env}=x,now=x.now();
  if(!self) {
    db.sqlite.prepare('INSERT INTO tenants VALUES(?)').run(s.tenant);
    db.sqlite.prepare('INSERT INTO installations VALUES(?,?,?,?)').run(s.tenant,s.installation,s.environment,'Synthetic integration');
    db.sqlite.prepare('INSERT INTO request_limits VALUES(?,1000,1000,10000)').run(s.tenant);
    db.sqlite.prepare(`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
      VALUES(?,'active','sdc-customer-monitoring-v1','version-process-status-only',?,?,'synthetic-admin','synthetic-window','synthetic-notify','synthetic-incident','synthetic-stop','synthetic-return','synthetic-backup',0,?,?)`).run(s.tenant,now-1,now+200*DAY,now,now);
    db.sqlite.prepare("INSERT INTO admin_memberships VALUES(?,?,?,'tenant_admin',1)").run(s.tenant,ISSUER,'synthetic-owner');
    for(const permission of ['fleet.read','fleet.manage','support.read','support.operate','lifecycle.manage'])db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at)
      VALUES(?,?,?,?,?,?,'installation',NULL,?,1,?,?,?,?)`).run(s.tenant,crypto.randomUUID(),ISSUER,'synthetic-owner',s.installation,s.environment,permission,env.REALM_EPOCH,now-1,now+200*DAY,now);
  }
  const identity={device_id:crypto.randomUUID(),key_id:crypto.randomUUID()},claim_id=crypto.randomUUID(),enrollment_id=crypto.randomUUID();
  db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,?,?,'Synthetic integration','active',?)").run(s.tenant,identity.device_id,s.installation,s.environment,now);
  db.sqlite.prepare("INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch) VALUES(?,?,?,1,'active',?,?,?,?,?)")
    .run(s.tenant,identity.device_id,identity.key_id,await encryptKey(env,s,identity.device_id,identity.key_id,KEY),env.KEK_ID,await digest(bytes(KEY)),now,env.REALM_EPOCH);
  db.sqlite.prepare(`INSERT INTO enrollments(tenant_id,enrollment_id,installation_id,environment,alias,token_hash,issued_at,token_expires_at,state,claim_id,device_id,key_id,consent_revision,realm_epoch)
    VALUES(?,?,?,?,'Synthetic integration',?,?,?,'active',?,?,?,?,?)`).run(s.tenant,enrollment_id,s.installation,s.environment,await digest(crypto.randomUUID()),now,now+DAY,claim_id,identity.device_id,identity.key_id,self?'sdc-self-monitoring-v1':'sdc-customer-monitoring-v1',env.REALM_EPOCH);
  return {s,identity,claim_id,enrollment_id};
}

async function setup(t,{customer=false,enabled=true,observer=null,includeSelf=false}={}) {
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  const env={...fleetEnv(db),CUSTOMER_ENABLED:customer?'true':'false',SUPPORT_ENABLED:'false',SUPPORT_HOST:'support.invalid',REALM_EPOCH:'synthetic-diagnostics-integration',...(enabled?{DIAGNOSTICS_ENABLED:'true'}:{})};
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?,activated_at=?').run(env.REALM_EPOCH,now);
  db.sqlite.exec('INSERT INTO global_request_limits VALUES(1,100000,1000000)');
  const jwt=await accessKeys(),console=createConsole(()=>now,jwt.fetcher,{observer}),broker=createSupportBroker(()=>now,{observer});
  const x={db,env,jwt,console,broker,now:()=>now,advance:ms=>{now+=ms;}};
  const target=await addScope(x,{tenant:customer?'tenant-a':'self',installation:customer?'installation-a':'self',environment:'synthetic'});Object.assign(x,target);
  if(includeSelf&&customer)x.self=await addScope(x,{tenant:'self',installation:'self',environment:'synthetic'});
  x.repo=new FleetRepository(db,()=>now,{tenant:x.s.tenant,globalLimits:true});
  x.adminIdentity={issuer:ISSUER,subject:'synthetic-owner',expiresAt:NOW+200*DAY,csrfExpiresAt:NOW+200*DAY};
  x.admin=async(path,body,options={})=>{
    const s=options.s??x.s,prefix=s.tenant==='self'?'':`/tenants/${s.tenant}/${s.installation}`;
    const payload={...body,...(options.csrf===false?{}:{csrf:await csrfToken(env,{issuer:ISSUER,subject:'synthetic-owner'},now,s.tenant)})};
    const raw=typeof options.raw==='function'?options.raw(payload):options.raw??JSON.stringify(payload),headers={'content-type':'application/json',origin:options.origin??'https://console.invalid'};
    if(options.auth!==false)headers['cf-access-jwt-assertion']=await jwt.token({exp:Math.floor(now/1000)+3600});
    return console.fetch(new Request('https://console.invalid'+prefix+'/admin/v1/diagnostics/'+path,{method:'POST',headers,body:raw}),options.env??env);
  };
  x.send=async(path,body,options={})=>broker.fetch(await fleetRequest('/v2/diagnostics/'+path,body,options.identity??x.identity,{now,host:'support.invalid',...options}),options.env??env);
  x.grant=(options={})=>x.admin('consents/grant',{consent_id:crypto.randomUUID(),device_id:(options.identity??x.identity).device_id,expires_at:now+89*DAY},options);
  x.event=()=>({component:'notification',stage:'send',code:'TIMEOUT',severity:'error',bucket_start:now-now%LIMITS.bucket_ms,count:3});
  x.batch=()=>({schema_version:VERSIONS.batch,batch_id:crypto.randomUUID(),consent_epoch:1,events:[x.event()],dropped_events:0,partial:false});
  x.stopBody=(approved=true)=>({stop_id:crypto.randomUUID(),confirm_tenant:x.s.tenant,reason_code:'CONSENT_WITHDRAWN',return_delete_ref:approved?'synthetic-return':null,delete_after:approved?now+DAY:null});
  x.stop=body=>requestTenantStop(body??x.stopBody(),env,x.s,x.repo,x.adminIdentity,crypto.randomUUID(),now);
  return x;
}

async function storedContent(x,target=x) {
  await ok(await x.grant({s:target.s,identity:target.identity}));
  const batch=x.batch();await ok(await x.send('events/report',batch,{identity:target.identity}));
  // Retention fixture: an already accepted typed artifact. The full approval/upload path is tested in diagnostics.test.js.
  const {s,identity,enrollment_id}=target,case_id=crypto.randomUUID(),approval_id=crypto.randomUUID(),artifact_id=crypto.randomUUID(),provision_id=crypto.randomUUID(),root_id=crypto.randomUUID();
  const actor=await actorRef(x.adminIdentity),artifact={schema_version:VERSIONS.artifact,case_id,events:[x.event()],dropped_events:0,partial:false},hash=await hashArtifact(artifact),now=x.now();
  x.db.sqlite.prepare(`INSERT INTO support_cases(tenant_id,case_id,installation_id,environment,device_id,product,purpose_code,state,case_epoch,policy_epoch,device_epoch,realm_epoch,created_by,creator_issuer,creator_subject,created_at,expires_at,content_expires_at)
    VALUES(?,?,?,?,?,'hermes-mcs','PROCESS_STALL','open',1,1,1,?,?,?,?,?, ?,?)`).run(s.tenant,case_id,s.installation,s.environment,identity.device_id,x.env.REALM_EPOCH,actor,ISSUER,'synthetic-owner',now,now+1800000,now+7*DAY);
  x.db.sqlite.prepare(`INSERT INTO diagnostic_artifact_approvals(tenant_id,approval_id,artifact_id,case_id,device_id,installation_id,environment,case_epoch,local_consent_epoch,artifact_kind,artifact_sha256,artifact_size,approved_by,approver_issuer,approver_subject,request_hash,created_at,expires_at,consumed_at)
    VALUES(?,?,?,?,?,?,?,1,1,?,?,?,?,?,?,?,?,?,?)`).run(s.tenant,approval_id,artifact_id,case_id,identity.device_id,s.installation,s.environment,VERSIONS.artifact,hash,artifactSize(artifact),actor,ISSUER,'synthetic-owner','b'.repeat(64),now,now+1800000,now);
  x.db.sqlite.prepare(`INSERT INTO diagnostic_case_artifacts(tenant_id,device_id,artifact_id,approval_id,case_id,case_epoch,local_consent_epoch,key_id,artifact_sha256,body_hash,artifact,content_state,accepted_at,content_expires_at,expires_at)
    VALUES(?,?,?,?,?,1,1,?,?,?,?,'stored',?,?,?)`).run(s.tenant,identity.device_id,artifact_id,approval_id,case_id,identity.key_id,hash,'c'.repeat(64),canonical(artifact),now,now+7*DAY,now+180*DAY);
  const bundle={schema_version:'sdc.provision.bundle.v1',provision_id,root_id,enrollment_id,policy_revision:crypto.randomUUID(),previous_provision_id:null,tenant:s.tenant,installation:s.installation,environment:s.environment,realm_epoch:x.env.REALM_EPOCH,profile_id:'monitor',generation:1,device_id:null,claim_id:null,device_epoch:null,origin:'https://ingest.invalid',audience:x.env.AUDIENCE,pins:[],console_origin:'https://console.invalid',issuer_ref:'synthetic-console',channel_ref:'authenticated-console-manual-v1',issued_by:actor,validator_revision:'sdc.provision.validator.v1',policy_hash:'d'.repeat(64),issued_at:now,import_expires_at:now+900000,expires_at:now+30*DAY};
  const bundleHash=await digest(canonical(bundle));
  x.db.sqlite.prepare('INSERT INTO provision_issuances VALUES('+Array(21).fill('?').join(',')+')').run(s.tenant,provision_id,s.installation,s.environment,root_id,'monitor',1,null,enrollment_id,null,null,null,x.env.REALM_EPOCH,bundle.policy_revision,bundle.policy_hash,'e'.repeat(64),bundleHash,canonical(bundle),now,now+900000,now+30*DAY);
  x.db.sqlite.prepare("INSERT INTO provision_heads VALUES(?,?,?,?,? ,NULL,?,1,'active',?)").run(s.tenant,s.installation,s.environment,root_id,'monitor',provision_id,now);
  return {batch,case_id,artifact_id,approval_id,provision_id,root_id};
}

const restrictions={capabilities:{exclusiveWriter:true,tenantScoped:true,authoritativeAbsence:true,tracksInFlightAdds:true,stableReceipts:true},
  releaseOwned:async request=>({...request,receipt_id:'synthetic-release'}),
  inspectOwned:async request=>({...request,complete:true,authoritative:true,all_adds_terminal:true,owned_remaining:0,proof_hash:'f'.repeat(64)})};

test('ERR-INTEGRATION real Console owner consent and HMAC report work with DIAGNOSTICS true and SUPPORT false',async t=>{
  const x=await setup(t);const grant=await ok(await x.grant());assert.equal(grant.consent.active,true);
  const receipt=await ok(await x.send('events/report',x.batch()));assert.equal(receipt.content_state,'stored');
  const read=await ok(await x.admin('events/read',{device_id:x.identity.device_id}));assert.equal(read.events.length,1);
  assert.equal(count(x,'support_operations'),0);assert.equal(count(x,'heartbeat_transitions'),0);
});

test('ERR-INTEGRATION diagnostics default off refuses both public wrappers without adding records or observer messages',async t=>{
  const seen=[],x=await setup(t,{enabled:false,observer:async r=>{seen.push(r);return true;}});
  assert.equal((await x.grant()).status,403);assert.equal((await x.send('events/report',x.batch())).status,403);
  assert.equal(count(x,'diagnostic_event_consents'),0);assert.equal(count(x,'diagnostic_batches'),0);assert.deepEqual(seen,[]);
});

test('ERR-INTEGRATION Console requires current self owner JWT CSRF Origin and rechecks role in the mutation CAS',async t=>{
  for(const options of [{auth:false},{csrf:false},{origin:'https://foreign.invalid'}]){const x=await setup(t);assert.ok((await x.grant(options)).status>=400);assert.equal(count(x,'diagnostic_event_consents'),0);}
  const x=await setup(t);x.db.beforeBatch=()=>x.db.sqlite.exec("UPDATE admin_memberships SET role='auditor' WHERE tenant_id='self' AND subject='synthetic-owner'");
  assert.ok((await x.grant()).status>=400);assert.equal(count(x,'diagnostic_event_consents'),0);
});

test('ERR-INTEGRATION Console and Broker reject BOM and duplicate JSON before diagnostic storage',async t=>{
  const x=await setup(t),grant={consent_id:crypto.randomUUID(),device_id:x.identity.device_id,expires_at:NOW+DAY};
  for(const raw of [v=>'\ufeff'+JSON.stringify(v),v=>JSON.stringify(v).replace('"device_id":','"device_id":"00000000-0000-4000-8000-000000000000","device_id":')])assert.equal((await x.admin('consents/grant',grant,{raw})).status,400);
  await ok(await x.grant());const batch=x.batch();
  for(const raw of ['\ufeff'+JSON.stringify(batch),JSON.stringify(batch).replace('"consent_epoch":1','"consent_epoch":1,"consent_epoch":1')])assert.equal((await x.send('events/report',batch,{raw})).status,400);
  assert.equal(count(x,'diagnostic_batches'),0);
});

test('ERR-INTEGRATION wrapper failures emit only fixed observer metadata once and never recurse into failing D1',async t=>{
  const seen=[],x=await setup(t,{observer:async record=>{seen.push(record);return true;}});await ok(await x.grant());
  x.db.failSQL=/INSERT INTO diagnostic_batches/;assert.equal((await x.send('events/report',x.batch())).status,503);
  x.db.failSQL=/INSERT INTO diagnostic_event_consents/;assert.equal((await x.grant()).status,503);
  assert.deepEqual(seen.map(r=>r.component),['diagnostics','console']);
  for(const record of seen){assert.deepEqual(Object.keys(record).sort(),['bucket_start','code','component','schema_version']);assert.equal(record.code,'UNEXPECTED');assert.equal(record.bucket_start,NOW-NOW%LIMITS.bucket_ms);}
  assert.equal(count(x,'diagnostic_batches'),0);
});

for(const customer of [false,true])test(`ERR-INTEGRATION ${customer?'customer':'self'} diagnostics page shows scope consent retention and bounded controls without mutating on GET`,async t=>{
  const x=await setup(t,{customer});await ok(await x.grant());const batch={...x.batch(),partial:true,dropped_events:5};await ok(await x.send('events/report',batch));
  const prefix=customer?`/tenants/${x.s.tenant}/${x.s.installation}`:'',headers={'cf-access-jwt-assertion':await x.jwt.token({exp:Math.floor(x.now()/1000)+3600})};
  const get=device=>x.console.fetch(new Request(`https://console.invalid${prefix}/devices/${device}/diagnostics`,{headers}),x.env);
  const response=await get(x.identity.device_id);assert.equal(response.status,200);assert.equal(response.headers.get('cache-control'),'no-store');
  assert.match(response.headers.get('content-security-policy'),/default-src 'none'/);assert.match(response.headers.get('content-security-policy'),/frame-ancestors 'none'/);
  const html=await response.text();
  for(const text of [x.identity.device_id,x.s.environment,'通常監視・案件の同意とは別','component','stage','code','severity','本文は7日','記録は180日','partial・drop','有効な同意世代','TIMEOUT'])assert.ok(html.includes(text),text);
  for(const route of ['consents/grant','consents/revoke','events/delete','events/deletion'])assert.ok(html.includes(`data-api="${prefix}/admin/v1/diagnostics/${route}"`),route);
  assert.ok(html.includes('data-diagnostics="true"'));assert.doesNotMatch(html,/<input[^>]+type="file"/i);assert.ok(html.includes('>5</td>'));
  assert.ok(html.includes('重大度で絞り込む'));assert.ok(html.includes('最大500件'));
  const severity=html.match(/data-diagnostic-severity="([^"]+)"/)[1],rows=[{dataset:{diagnosticSeverity:severity},hidden:false},{dataset:{diagnosticSeverity:'critical'},hidden:false}],status={textContent:''},handlers={};
  const document={addEventListener:(name,fn)=>{handlers[name]=fn;},querySelectorAll:()=>rows,getElementById:()=>status};
  runInNewContext(html.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/)[1],{document});
  handlers.change({target:{id:'diagnostic-severity',value:'critical'}});assert.equal(rows[0].hidden,severity!=='critical');assert.equal(rows[1].hidden,false);
  handlers.change({target:{id:'diagnostic-severity',value:'not-present'}});assert.equal(status.textContent,'0件を表示');assert.ok(rows.every(row=>row.hidden));
  handlers.change({target:{id:'diagnostic-severity',value:''}});assert.equal(status.textContent,'2件を表示');assert.ok(rows.every(row=>!row.hidden));
  assert.equal(count(x,'diagnostic_event_consents'),1);assert.equal(count(x,'diagnostic_events'),1);assert.equal(count(x,'diagnostic_deletions'),0);
  assert.equal((await get(crypto.randomUUID())).status,403);
  if(customer)x.db.sqlite.prepare("UPDATE admin_scope_grants SET revoked_at=? WHERE tenant_id=? AND permission='support.read'").run(x.now(),x.s.tenant);
  else x.db.sqlite.exec("UPDATE admin_memberships SET role='auditor' WHERE tenant_id='self' AND subject='synthetic-owner'");
  assert.equal((await get(x.identity.device_id)).status,403);
});

test('ERR-INTEGRATION scheduled retention expires seven-day content and preserves 180-day tombstones and replay denial',async t=>{
  const x=await setup(t),saved=await storedContent(x);x.advance(7*DAY);await runRetention(x.env,x.s,x.repo);
  assert.equal(count(x,'diagnostic_events'),0);assert.equal(count(x,'diagnostic_batches'),1);
  const batch=x.db.sqlite.prepare('SELECT content_state FROM diagnostic_batches').get(),artifact=x.db.sqlite.prepare('SELECT artifact,content_state FROM diagnostic_case_artifacts').get();
  assert.equal(batch.content_state,'expired');assert.equal(artifact.content_state,'expired');assert.equal(artifact.artifact,null);
  assert.equal((await ok(await x.send('events/report',saved.batch))).content_state,'expired');
  assert.equal((await x.send('events/report',{...saved.batch,partial:true})).status,409);
  x.advance(173*DAY);await runRetention(x.env,x.s,x.repo);assert.equal(count(x,'diagnostic_batches'),0);assert.equal(count(x,'diagnostic_case_artifacts'),0);
});

test('ERR-INTEGRATION disabled retention integration does not touch diagnostic tables or broaden ordinary retention',async t=>{
  const x=await setup(t);await storedContent(x);delete x.env.DIAGNOSTICS_ENABLED;x.advance(7*DAY);
  x.db.failSQL=/\bdiagnostic_(events|batches|case_artifacts|event_consents|artifact_approvals|deletions)\b/;await runRetention(x.env,x.s,x.repo);x.db.failSQL=null;
  assert.equal(count(x,'diagnostic_events'),1);assert.equal(x.db.sqlite.prepare('SELECT content_state FROM diagnostic_batches').get().content_state,'stored');
});

test('ERR-INTEGRATION tenant stop atomically revokes diagnostic and provision authority while preserving content deadlines',async t=>{
  const x=await setup(t,{customer:true}),saved=await storedContent(x),before=x.db.sqlite.prepare('SELECT accepted_at,content_expires_at,expires_at FROM diagnostic_batches').get();
  await x.stop();assert.equal(x.db.sqlite.prepare('SELECT revoked_at FROM diagnostic_event_consents').get().revoked_at,NOW);
  assert.equal(x.db.sqlite.prepare('SELECT revoked_at FROM diagnostic_artifact_approvals').get().revoked_at,NOW);
  assert.deepEqual(x.db.sqlite.prepare('SELECT accepted_at,content_expires_at,expires_at FROM diagnostic_batches').get(),before);
  assert.equal(x.db.sqlite.prepare('SELECT content_state FROM diagnostic_batches').get().content_state,'stored');assert.notEqual(x.db.sqlite.prepare('SELECT artifact FROM diagnostic_case_artifacts').get().artifact,null);
  assert.deepEqual({...x.db.sqlite.prepare('SELECT generation,state FROM provision_heads WHERE provision_id=?').get(saved.provision_id)},{generation:2,state:'revoked'});
  assert.notEqual((await x.send('events/report',x.batch())).status,200);
});

test('ERR-INTEGRATION tenant stop audit failure rolls diagnostic revocation and provision head changes back together',async t=>{
  const x=await setup(t,{customer:true});await storedContent(x);x.db.failSQL=/INSERT INTO audit_events/;await assert.rejects(x.stop(),/SYNTHETIC_DB_FAILURE/);
  assert.equal(x.db.sqlite.prepare('SELECT revoked_at FROM diagnostic_event_consents').get().revoked_at,null);
  assert.equal(x.db.sqlite.prepare('SELECT revoked_at FROM diagnostic_artifact_approvals').get().revoked_at,null);
  assert.deepEqual({...x.db.sqlite.prepare('SELECT generation,state FROM provision_heads').get()},{generation:1,state:'active'});
  assert.equal(x.db.sqlite.prepare('SELECT state FROM tenant_contracts').get().state,'active');assert.equal(count(x,'tenant_stops'),0);
});

test('ERR-INTEGRATION ambiguous installation scope still rejects stop before diagnostics or provision mutate',async t=>{
  const x=await setup(t,{customer:true});await storedContent(x);
  x.db.sqlite.prepare("INSERT INTO installations VALUES(?,'second','synthetic','Synthetic second')").run(x.s.tenant);
  await assert.rejects(x.stop(),e=>e.status===403);assert.equal(x.db.sqlite.prepare('SELECT revoked_at FROM diagnostic_event_consents').get().revoked_at,null);
  assert.equal(x.db.sqlite.prepare('SELECT state FROM provision_heads').get().state,'active');
});

test('ERR-INTEGRATION unresolved release proof and stop-only consent never authorize diagnostic destruction',async t=>{
  for(const approved of [false,true]) {
    const x=await setup(t,{customer:true});await storedContent(x);await x.stop(x.stopBody(approved));x.advance(DAY);
    if(!approved)await reconcileTenantStop(x.env,x.s,x.repo,{restrictions});
    const result=await runRetention(x.env,x.s,x.repo);assert.equal(result.destroyed,false);assert.equal(count(x,'diagnostic_events'),1);
    assert.notEqual(x.db.sqlite.prepare('SELECT artifact FROM diagnostic_case_artifacts').get().artifact,null);
  }
});

test('ERR-INTEGRATION approved destruction removes diagnostic content only after authoritative release and keeps tombstones',async t=>{
  const x=await setup(t,{customer:true});await storedContent(x);await x.stop();await reconcileTenantStop(x.env,x.s,x.repo,{restrictions});
  assert.equal((await runRetention(x.env,x.s,x.repo)).destroyed,false);x.advance(DAY);
  assert.equal((await runRetention(x.env,x.s,x.repo)).destroyed,true);assert.equal(count(x,'diagnostic_events'),0);assert.equal(count(x,'diagnostic_batches'),1);
  assert.equal(x.db.sqlite.prepare('SELECT content_state FROM diagnostic_batches').get().content_state,'deleted');
  assert.deepEqual({...x.db.sqlite.prepare('SELECT artifact,content_state FROM diagnostic_case_artifacts').get()},{artifact:null,content_state:'deleted'});
  assert.equal(x.db.sqlite.prepare('SELECT state FROM tenant_contracts').get().state,'deleted');
  assert.deepEqual({...x.db.sqlite.prepare('SELECT generation,state FROM provision_heads').get()},{generation:2,state:'revoked'});
});

test('ERR-INTEGRATION destruction failure rolls diagnostic erasure back with the existing approved tenant transaction',async t=>{
  const x=await setup(t,{customer:true});await storedContent(x);await x.stop();await reconcileTenantStop(x.env,x.s,x.repo,{restrictions});x.advance(DAY);
  x.db.failSQL=/UPDATE device_credentials SET status='revoked',ciphertext=/;await assert.rejects(runRetention(x.env,x.s,x.repo),/SYNTHETIC_DB_FAILURE/);
  assert.equal(count(x,'diagnostic_events'),1);assert.equal(x.db.sqlite.prepare('SELECT content_state FROM diagnostic_batches').get().content_state,'stored');
  assert.notEqual(x.db.sqlite.prepare('SELECT artifact FROM diagnostic_case_artifacts').get().artifact,null);assert.equal(x.db.sqlite.prepare('SELECT state FROM tenant_contracts').get().state,'retention');
});

test('ERR-INTEGRATION realm quarantine revokes every existing tenant diagnostic grant and preserves content for retention',async t=>{
  const x=await setup(t,{customer:true,includeSelf:true});await storedContent(x);await storedContent(x,x.self);
  const expected_epoch=x.env.REALM_EPOCH;x.env.REALM_EPOCH='synthetic-restored-diagnostics';
  await quarantineRealm(x.env,new FleetRepository(x.db,x.now),{expected_epoch,new_epoch:x.env.REALM_EPOCH,approval_id:crypto.randomUUID()});
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM diagnostic_event_consents WHERE revoked_at IS NULL').get().n,0);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM diagnostic_artifact_approvals WHERE revoked_at IS NULL').get().n,0);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM provision_heads WHERE state='active'").get().n,0);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM diagnostic_case_artifacts WHERE artifact IS NOT NULL AND content_state='stored'").get().n,2);
  assert.equal((await x.send('events/report',x.batch())).status,403);assert.equal(x.db.sqlite.prepare('SELECT quarantine FROM realm_settings').get().quarantine,1);
});

test('ERR-INTEGRATION typed credential 5xx reaches the observer with the fixed code',async t=>{
  const seen=[],x=await setup(t,{observer:async record=>{seen.push(record);return true;}});
  const env={...x.env,FLEET_KEK:'SYNTHETIC_INVALID_KEY'};
  const response=await x.send('events/status',{schema_version:VERSIONS.statusRequest,batch_ids:[]},{env});
  assert.equal(response.status,503);assert.equal((await response.json()).code,'KEY_UNAVAILABLE');
  assert.deepEqual(seen.map(r=>[r.component,r.code]),[['diagnostics','KEY_UNAVAILABLE']]);
  for(const [header,value,code] of [['content-type','text/plain','UNSUPPORTED_MEDIA'],['content-encoding','gzip','UNSUPPORTED_ENCODING']]){
    const request=await fleetRequest('/v2/diagnostics/events/status',{schema_version:VERSIONS.statusRequest,batch_ids:[]},x.identity,{now:x.now(),host:'support.invalid'});
    request.headers.set(header,value);const denied=await x.broker.fetch(request,x.env);assert.equal(denied.status,415);assert.equal((await denied.json()).code,code);
  }
  assert.equal(seen.length,1);
});
