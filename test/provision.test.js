import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetRequest, fleetHeartbeat, accessFixture } from './support.js';
import { createConsole } from '../fleet/console.js';
import { createIngest, CONSENT, CUSTOMER_CONSENT } from '../fleet/ingest.js';
import { csrfToken } from '../fleet/access.js';
import { encryptKey, bytes, verifyDevice } from '../fleet/crypto.js';
import { FleetRepository } from '../fleet/repository.js';
import { canonical } from '../fleet/support/contracts.js';
import { digest } from '../src/security.js';
import { configureProvisionAuthority, provisionDeviceGuard } from '../fleet/provision.js';

// Public synthetic SPKIs only. No private signing keys, real devices or external requests.
const supportPins=JSON.parse(readFileSync(new URL('../contracts/support/signature-vectors.json',import.meta.url),'utf8')).pinned_keys;
const restartPins=JSON.parse(readFileSync(new URL('../contracts/support/restart-signature-vectors.json',import.meta.url),'utf8')).pinned_keys;
const autoPin=JSON.parse(readFileSync(new URL('../contracts/provision/provision-vectors.json',import.meta.url),'utf8')).positive.find(e=>e.name==='auto bundle').value.pins[0];
const clone=structuredClone,DAY=86400000,ISSUER='https://synthetic.cloudflareaccess.com';
let access;
const jwtFixture=()=>access??=accessFixture(fleetEnv(null),NOW);
const unwrap=value=>{const {request_id,...body}=value;return body;};
const same=(a,b)=>assert.equal(canonical(a),canonical(b));
async function ok(response,status=200) {
  assert.equal(response.status,status,JSON.stringify(await response.clone().json()));
  assert.equal(response.headers.get('cache-control'),'no-store');
  return unwrap(await response.json());
}
async function refused(response,status) {
  if(status!==undefined)assert.equal(response.status,status,JSON.stringify(await response.clone().json()));
  else assert.ok(response.status>=400&&response.status<500,JSON.stringify(await response.clone().json()));
  const value=await response.json();assert.deepEqual(Object.keys(value).sort(),['code','request_id']);
  return value;
}
const policy=()=>({schema_version:'sdc.provision.policy.v1',issuer_ref:'synthetic-console',policy_revision:crypto.randomUUID(),channel_ref:'authenticated-console-manual-v1',profiles:[
  {profile_id:'monitor',origin:'https://ingest.invalid',audience:'sdc:synthetic',pins:[]},
  // The public fixture SPKI is reused in a synthetic policy granting all three required diagnostic purposes.
  {profile_id:'support',origin:'https://support.invalid',audience:'sdc:synthetic',pins:supportPins.map(p=>({...clone(p),purposes:['operation','execution-grant','consent-preview']}))},
  {profile_id:'restart',origin:'https://support.invalid',audience:'sdc:synthetic',pins:clone(restartPins)},
  // The synthetic auto pin reuses the public fixture SPKI with the vector sha256hex kid and all eight v3 purposes.
  {profile_id:'auto',origin:'https://auto.invalid',audience:'sdc:auto',pins:[clone(autoPin)]},
]});

async function setup(t,{customer=false,configured=true,policyValue=policy()}={}) {
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  const env={...fleetEnv(db),CUSTOMER_ENABLED:customer?'true':'false',REALM_EPOCH:'synthetic-provision-realm',PROVISION_ENABLED:'true',PROVISION_POLICY:JSON.stringify(policyValue)};
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?,activated_at=?').run(env.REALM_EPOCH,now);
  db.sqlite.exec('INSERT INTO global_request_limits VALUES(1,100000,1000000)');
  const s={tenant:customer?'tenant-a':'self',installation:customer?'installation-a':'self',environment:'synthetic'};
  const contract=tenant=>db.sqlite.prepare(`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
    VALUES(?,'active',?,'version-process-status-only',?,?,'synthetic-admin','synthetic-window','synthetic-notify','synthetic-incident','synthetic-stop','synthetic-return','synthetic-backup',0,?,?)`).run(tenant,tenant==='self'?CONSENT:CUSTOMER_CONSENT,now-1,now+60*DAY,now,now);
  contract('self');
  if(customer) {
    db.sqlite.prepare('INSERT INTO tenants VALUES(?)').run(s.tenant);
    db.sqlite.prepare('INSERT INTO installations VALUES(?,?,?,?)').run(s.tenant,s.installation,s.environment,'Synthetic customer');
    db.sqlite.prepare('INSERT INTO request_limits VALUES(?,1000,1000,10000)').run(s.tenant);contract(s.tenant);
    db.sqlite.prepare("INSERT INTO admin_memberships VALUES(?,?,?,'tenant_admin',1)").run(s.tenant,ISSUER,'synthetic-owner');
    for(const permission of ['fleet.read','fleet.manage'])db.sqlite.prepare(`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,created_at)
      VALUES(?,?,?,?,?,?,'installation',NULL,?,1,?,?,?,?)`).run(s.tenant,crypto.randomUUID(),ISSUER,'synthetic-owner',s.installation,s.environment,permission,env.REALM_EPOCH,now-1,now+60*DAY,now);
  }
  const jwt=await jwtFixture(),console=createConsole(()=>now,jwt.fetcher),ingest=createIngest(()=>now);
  const repo=new FleetRepository(db,()=>now,{tenant:s.tenant,globalLimits:true});
  const x={db,env,s,repo,jwt,console,ingest,policy:policyValue,now:()=>now,advance:ms=>{now+=ms;},setTime:value=>{now=value;},contract,
    prefix:customer?`/tenants/${s.tenant}/${s.installation}`:''};
  const authorityRepo=new FleetRepository(db,()=>now,{globalLimits:true});
  x.configure=(expected_policy_hash=null,expected_policy_revision=null,approval_id=crypto.randomUUID())=>configureProvisionAuthority(env,authorityRepo,{expected_policy_hash,expected_policy_revision,approval_id});
  x.adminPayload=async body=>({...body,csrf:await csrfToken(env,{issuer:ISSUER,subject:'synthetic-owner'},now,s.tenant)});
  x.admin=async(path,body,options={})=>{
    const payload=await x.adminPayload(body),raw=typeof options.raw==='function'?options.raw(payload):options.raw??JSON.stringify(payload);
    const headers={'content-type':options.contentType??'application/json',origin:options.origin??'https://console.invalid',...options.headers};
    if(options.auth!==false)headers['cf-access-jwt-assertion']=options.token??await jwt.token({exp:Math.floor(now/1000)+3600});
    const method=options.method??'POST';
    return console.fetch(new Request('https://'+(options.host??'console.invalid')+(options.prefix??x.prefix)+path,{method,headers,...(method==='GET'?{}:{body:raw})}),options.env??env);
  };
  x.send=async(path,body,identity=x.identity,options={})=>ingest.fetch(await fleetRequest(path,body,identity,{now,...options}),options.env??env);
  x.issued=async()=>{
    const result=await ok(await x.admin('/admin/v1/enrollments',{alias:'Synthetic provision'}),201);
    return result;
  };
  x.activate=async enrollment=>{
    enrollment??=await x.issued();const claim_id=crypto.randomUUID();
    const r=await x.send('/v2/enrollments/claim',{claim_id,token:enrollment.token,key:KEY,connector_version:'0.1.0',...(customer?{credential_storage:'keychain'}:{})},null);
    assert.equal(r.status,202,JSON.stringify(await r.clone().json()));const identity=await r.json();
    const fingerprint=db.sqlite.prepare('SELECT fingerprint FROM enrollments WHERE enrollment_id=?').get(enrollment.enrollment_id).fingerprint;
    await ok(await x.admin('/admin/v1/enrollments/approve',{enrollment_id:enrollment.enrollment_id,fingerprint:fingerprint.slice(0,16)}));
    await ok(await x.send('/v2/enrollments/confirm',{claim_id,consent_revision:customer?CUSTOMER_CONSENT:CONSENT},identity));
    x.identity={device_id:identity.device_id,key_id:identity.key_id};x.enrollment=enrollment;x.claim_id=claim_id;return x.identity;
  };
  x.issueBody=(enrollment,profile_id='monitor',extra={})=>({schema_version:'sdc.provision.issue.v1',issue_id:crypto.randomUUID(),root_id:crypto.randomUUID(),profile_id,enrollment_id:enrollment.enrollment_id,device_id:profile_id==='monitor'?null:x.identity.device_id,expected_generation:0,expected_provision_id:null,...extra});
  x.issue=async(profile_id='monitor',extra={})=>{
    const enrollment=profile_id==='monitor'?await x.issued():x.enrollment??(await x.activate(),x.enrollment);
    const body=x.issueBody(enrollment,profile_id,extra),result=await ok(await x.admin('/admin/v1/provisioning/issue',body),201);
    return {body,...result};
  };
  x.statusBody=(o,local_receipt_id=crypto.randomUUID())=>({schema_version:'sdc.provision.status.v1',provision_id:o.bundle.provision_id,root_id:o.bundle.root_id,bundle_hash:o.bundle_hash,local_receipt_id});
  x.ackBody=(o,extra={})=>({schema_version:'sdc.provision.ack.v1',ack_id:crypto.randomUUID(),provision_id:o.bundle.provision_id,root_id:o.bundle.root_id,bundle_hash:o.bundle_hash,local_receipt_id:crypto.randomUUID(),applied_at:now,...extra});
  x.readBody=o=>({schema_version:'sdc.provision.read.v1',provision_id:o.bundle.provision_id,root_id:o.bundle.root_id});
  x.revokeBody=o=>({schema_version:'sdc.provision.revoke.v1',revoke_id:crypto.randomUUID(),provision_id:o.bundle.provision_id,root_id:o.bundle.root_id,bundle_hash:o.bundle_hash,expected_generation:o.bundle.generation});
  x.issuanceCount=()=>db.sqlite.prepare('SELECT COUNT(*) n FROM provision_issuances').get().n;
  x.ackCount=()=>db.sqlite.prepare('SELECT COUNT(*) n FROM provision_acks').get().n;
  x.budgets=()=>db.sqlite.prepare('SELECT tenant_id,resource,bucket,count FROM admission_usage ORDER BY tenant_id,resource,bucket').all();
  if(configured)await x.configure();return x;
}

test('PROVISION monitor is issued before any device and binds exact public bytes to its unused enrollment',async t=>{
  const x=await setup(t),o=await x.issue(),b=o.bundle;
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM devices').get().n,0);
  assert.equal(b.provision_id,o.body.issue_id);assert.equal(b.enrollment_id,o.body.enrollment_id);assert.equal(b.root_id,o.body.root_id);
  assert.equal(b.previous_provision_id,null);assert.equal(b.generation,1);assert.equal(b.device_id,null);assert.equal(b.claim_id,null);assert.equal(b.device_epoch,null);
  assert.equal(b.origin,'https://ingest.invalid');assert.deepEqual(b.pins,[]);assert.equal(b.console_origin,'https://console.invalid');
  assert.equal(b.channel_ref,'authenticated-console-manual-v1');assert.equal(b.validator_revision,'sdc.provision.validator.v1');
  assert.equal(o.bundle_hash,await digest(canonical(b)));assert.equal(b.policy_hash,await digest(canonical(x.policy)));
  assert.equal(b.issued_at,NOW);assert.ok(b.import_expires_at<=NOW+900000);assert.ok(b.expires_at<=NOW+30*DAY);
  assert.equal(x.db.sqlite.prepare('SELECT bundle FROM provision_issuances').get().bundle,canonical(b));
});

test('PROVISION monitor ACK belongs to the actual registered enrollment and null status is no application proof',async t=>{
  const x=await setup(t),enrollment=await x.issued(),body=x.issueBody(enrollment),o={body,...await ok(await x.admin('/admin/v1/provisioning/issue',body),201)};
  await x.activate(enrollment);const ack=x.ackBody(o),before=await ok(await x.send('/v2/provisioning/status',x.statusBody(o,ack.local_receipt_id)));
  assert.equal(before.status.state,'current');assert.equal(before.status.receipt,null);assert.equal(before.bundle,undefined);
  const result=await ok(await x.send('/v2/provisioning/ack',ack));
  assert.equal(result.receipt.device_id,x.identity.device_id);assert.equal(result.receipt.claim_id,x.claim_id);assert.equal(result.receipt.key_id,x.identity.key_id);
  assert.equal(result.receipt.applied_at,ack.applied_at);assert.equal(result.receipt.accepted_at,NOW);
  const after=await ok(await x.send('/v2/provisioning/status',x.statusBody(o,ack.local_receipt_id)));same(after.status.receipt,result.receipt);
  assert.equal(after.status.current_generation,1);assert.equal(after.status.current_provision_id,o.bundle.provision_id);
});

for(const profile of ['support','restart','auto'])test(`PROVISION ${profile} uses an existing active device claim and only that profile's public pins`,async t=>{
  const x=await setup(t);await x.activate();const o=await x.issue(profile),b=o.bundle;
  assert.equal(b.device_id,x.identity.device_id);assert.equal(b.claim_id,x.claim_id);
  assert.equal(b.device_epoch,x.db.sqlite.prepare('SELECT policy_epoch FROM devices WHERE tenant_id=? AND device_id=?').get(x.s.tenant,x.identity.device_id).policy_epoch);
  const expected=x.policy.profiles.find(p=>p.profile_id===profile);same(b.pins,expected.pins);assert.equal(b.origin,expected.origin);
  assert.ok(b.expires_at<=Math.min(...expected.pins.map(p=>p.expires_at)));
  await ok(await x.send('/v2/provisioning/ack',x.ackBody(o)));assert.equal(x.ackCount(),1);
});

test('PROVISION a selected future or expired support pin prevents export without blocking the independent monitor profile',async t=>{
  for(const future of [false,true]) {
    const p=policy(),pin=p.profiles.find(profile=>profile.profile_id==='support').pins[0];
    if(future)pin.not_before=NOW+1000;else pin.expires_at=NOW;
    const x=await setup(t,{policyValue:p});await x.activate();
    const r=await x.admin('/admin/v1/provisioning/issue',x.issueBody(x.enrollment,'support'));assert.equal(r.status,503);assert.equal((await r.json()).bundle,undefined);assert.equal(x.issuanceCount(),0);
    const monitor=await x.issue();assert.equal(monitor.bundle.profile_id,'monitor');assert.deepEqual(monitor.bundle.pins,[]);
  }
});

test('PROVISION an active device profile cannot be cloned to another root before an explicit revocation',async t=>{
  const x=await setup(t);await x.activate();const first=await x.issue('support'),other=x.issueBody(x.enrollment,'support');
  await refused(await x.admin('/admin/v1/provisioning/issue',other),409);assert.equal(x.issuanceCount(),1);
  await ok(await x.admin('/admin/v1/provisioning/revoke',x.revokeBody(first)));
  const second=await ok(await x.admin('/admin/v1/provisioning/issue',{...other,issue_id:crypto.randomUUID()}),201);
  assert.equal(second.bundle.root_id,other.root_id);assert.equal(second.bundle.device_id,first.bundle.device_id);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM provision_heads WHERE state='active'").get().n,1);
});

test('PROVISION opt in initialized realm current authority and global admission limits are mandatory',async t=>{
  for(const change of ['disabled','missing_policy','unconfigured','legacy','quarantine','external_realm','no_limits']) {
    const x=await setup(t,{configured:change!=='unconfigured'}),e=await x.issued(),body=x.issueBody(e);
    if(change==='disabled')delete x.env.PROVISION_ENABLED;
    if(change==='missing_policy')delete x.env.PROVISION_POLICY;
    if(change==='legacy'){delete x.env.REALM_EPOCH;x.db.sqlite.exec('UPDATE realm_settings SET initialized=0,realm_epoch=NULL,quarantine=1');}
    if(change==='quarantine')x.db.sqlite.exec('UPDATE realm_settings SET quarantine=1');
    if(change==='external_realm')x.env.REALM_EPOCH='synthetic-restored';
    if(change==='no_limits')x.db.sqlite.exec('DELETE FROM global_request_limits');
    const response=await x.admin('/admin/v1/provisioning/issue',body);assert.ok(response.status>=400,change);assert.equal(x.issuanceCount(),0,change);
  }
});

test('PROVISION authority configuration has no HTTP route and requires the exact previous policy CAS',async t=>{
  const x=await setup(t,{configured:false}),e=await x.issued(),body=x.issueBody(e);
  assert.ok((await x.admin('/admin/v1/provisioning/issue',body)).status>=400);
  await refused(await x.admin('/admin/v1/provisioning/configure',{schema_version:'sdc.provision.policy.v1',policy_hash:'a'.repeat(64)}));
  await x.configure();const first=x.db.sqlite.prepare('SELECT * FROM provision_authority').get();
  await assert.rejects(x.configure());assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM provision_authority_receipts').get().n,1);
  await assert.rejects(x.configure('b'.repeat(64),first.policy_revision));same(x.db.sqlite.prepare('SELECT * FROM provision_authority').get(),first);
});

test('PROVISION policy rejects private or arbitrary trust material and wrong or incomplete purpose coverage',async t=>{
  for(const mutate of [p=>p.secret='synthetic-forbidden',p=>p.profiles[0].origin='https://ingest.invalid/path',p=>p.profiles[0].origin='https://user@ingest.invalid',
    p=>p.profiles[0].origin='https://ingest.invalid:8443',p=>p.profiles[0].pins=clone(restartPins),p=>p.profiles[1].pins[0].purposes=['operation','execution-grant'],
    p=>p.profiles[1].pins[0].purposes=['restart-operation'],p=>p.profiles.push(clone(p.profiles[0])),p=>p.profiles[1].pins[0].private_key='synthetic-forbidden']) {
    const p=policy();mutate(p);const x=await setup(t,{configured:false,policyValue:p});await assert.rejects(x.configure());assert.equal(x.issuanceCount(),0);
  }
});

test('PROVISION Console requires authenticated current owner or tenant admin CSRF exact Origin host and POST',async t=>{
  const x=await setup(t),e=await x.issued(),body=x.issueBody(e);
  for(const options of [{auth:false},{origin:'https://foreign.invalid'},{raw:JSON.stringify(body)},{host:'foreign.invalid'},{method:'GET'},{headers:{range:'bytes=0-1'}}])await refused(await x.admin('/admin/v1/provisioning/issue',body,options));
  x.db.sqlite.exec("UPDATE admin_memberships SET active=0 WHERE tenant_id='self'");await refused(await x.admin('/admin/v1/provisioning/issue',body));assert.equal(x.issuanceCount(),0);
  for(const role of ['support_operator','auditor']) {
    const y=await setup(t,{customer:true}),enrollment=await y.issued();y.db.sqlite.prepare('UPDATE admin_memberships SET role=? WHERE tenant_id=?').run(role,y.s.tenant);
    await refused(await y.admin('/admin/v1/provisioning/issue',y.issueBody(enrollment)),403);assert.equal(y.issuanceCount(),0);
  }
});

test('PROVISION requests are closed and cannot supply URLs keys arbitrary paths periods or private fields',async t=>{
  const x=await setup(t);await x.activate();const o=await x.issue('support'),routes=[
    ['admin','/admin/v1/provisioning/issue',x.issueBody(x.enrollment,'support')],['admin','/admin/v1/provisioning/read',x.readBody(o)],
    ['admin','/admin/v1/provisioning/revoke',x.revokeBody(o)],['send','/v2/provisioning/status',x.statusBody(o)],['send','/v2/provisioning/ack',x.ackBody(o)],
  ];
  for(const [transport,path,body]of routes)for(const field of ['url','path','pins','key','expires_at','patient_id','raw_log'])await refused(await x[transport](path,{...body,[field]:'synthetic-forbidden'}),400);
  assert.equal(x.issuanceCount(),1);assert.equal(x.ackCount(),0);
});

test('PROVISION raw JSON rejects BOM duplicate keys oversize and nonJSON before storage',async t=>{
  const x=await setup(t),e=await x.issued(),body=x.issueBody(e);
  for(const raw of [v=>'\ufeff'+JSON.stringify(v),v=>JSON.stringify(v).replace('"root_id":','"root_id":"00000000-0000-4000-8000-000000000000","root_id":'),()=>'{"padding":"'+'x'.repeat(16384)+'"}'])await refused(await x.admin('/admin/v1/provisioning/issue',body,{raw}));
  await refused(await x.admin('/admin/v1/provisioning/issue',body,{contentType:'text/plain'}),415);assert.equal(x.issuanceCount(),0);
  await x.activate(e);const o=await x.issue('support'),ack=x.ackBody(o);
  for(const raw of ['\ufeff'+JSON.stringify(ack),JSON.stringify(ack).replace('"root_id":','"root_id":"00000000-0000-4000-8000-000000000000","root_id":'),' '.repeat(16385)])await refused(await x.send('/v2/provisioning/ack',ack,x.identity,{raw}));
  assert.equal(x.ackCount(),0);
});

test('PROVISION issue ID and original CSRF raw bytes are immutable and exact replay does not renew times or quotas',async t=>{
  const x=await setup(t),e=await x.issued(),body=x.issueBody(e),raw=JSON.stringify(await x.adminPayload(body));
  const a=await ok(await x.admin('/admin/v1/provisioning/issue',body,{raw}),201),usage=x.budgets();x.advance(1000);
  same(await ok(await x.admin('/admin/v1/provisioning/issue',body,{raw})),a);assert.deepEqual(x.budgets(),usage);assert.equal(x.issuanceCount(),1);
  await refused(await x.admin('/admin/v1/provisioning/issue',body,{raw:JSON.stringify(JSON.parse(raw),null,1)}),409);
  await refused(await x.admin('/admin/v1/provisioning/issue',{...body,root_id:crypto.randomUUID()}),403);
});

test('PROVISION ACK ID and local receipt cannot be changed and replay retains the first accepted metadata',async t=>{
  const x=await setup(t);await x.activate();const o=await x.issue('support'),body=x.ackBody(o),a=await ok(await x.send('/v2/provisioning/ack',body)),usage=x.budgets();x.advance(1000);
  same(await ok(await x.send('/v2/provisioning/ack',body)),a);assert.deepEqual(x.budgets(),usage);assert.equal(x.ackCount(),1);
  await refused(await x.send('/v2/provisioning/ack',{...body,local_receipt_id:crypto.randomUUID()}),409);
  await refused(await x.send('/v2/provisioning/ack',body,x.identity,{raw:JSON.stringify(body,null,1)}),409);
});

test('PROVISION revoke ID is immutable and replay keeps the first tombstone generation time and dedicated count',async t=>{
  const x=await setup(t),o=await x.issue(),body=x.revokeBody(o),raw=JSON.stringify(await x.adminPayload(body));
  const a=await ok(await x.admin('/admin/v1/provisioning/revoke',body,{raw})),usage=x.budgets();x.advance(1000);
  same(await ok(await x.admin('/admin/v1/provisioning/revoke',body,{raw})),a);assert.equal(a.generation,2);assert.deepEqual(x.budgets(),usage);
  await refused(await x.admin('/admin/v1/provisioning/revoke',{...body,expected_generation:2}),409);
  await refused(await x.admin('/admin/v1/provisioning/revoke',body,{raw:JSON.stringify(JSON.parse(raw),null,1)}),409);
});

for(const kind of ['issue','ack','revoke'])test(`PROVISION ${kind} ACK loss reconciles its durable receipt without a second mutation`,async t=>{
  const x=await setup(t);await x.activate();let o,body,path,transport,raw;
  if(kind==='issue'){body=x.issueBody(x.enrollment,'support');path='/admin/v1/provisioning/issue';transport='admin';raw=JSON.stringify(await x.adminPayload(body));}
  else{o=await x.issue('support');body=kind==='ack'?x.ackBody(o):x.revokeBody(o);path=kind==='ack'?'/v2/provisioning/ack':'/admin/v1/provisioning/revoke';transport=kind==='ack'?'send':'admin';if(transport==='admin')raw=JSON.stringify(await x.adminPayload(body));}
  x.db.afterCommit=()=>{throw new Error('SYNTHETIC_ACK_LOSS');};
  const first=await x[transport](path,body,transport==='admin'?{raw}:undefined);assert.equal(first.status,503);
  const retry=await ok(await x[transport](path,body,transport==='admin'?{raw}:undefined));
  assert.equal(x.issuanceCount(),1);
  if(kind==='ack'){assert.equal(x.ackCount(),1);const s=await ok(await x.send('/v2/provisioning/status',x.statusBody(o,body.local_receipt_id)));same(s.status.receipt,retry.receipt);}
  if(kind==='issue')assert.equal(retry.bundle.provision_id,body.issue_id);
  if(kind==='revoke')assert.equal(retry.generation,2);
});

test('PROVISION monitor cannot bind claimed expired or foreign enrollment and support cannot use a pending device',async t=>{
  for(const change of ['claimed','expired','foreign','wrong_device']) {
    const x=await setup(t),enrollment=await x.issued(),body=x.issueBody(enrollment);
    if(change==='claimed')x.db.sqlite.prepare("UPDATE enrollments SET state='claimed' WHERE enrollment_id=?").run(enrollment.enrollment_id);
    if(change==='expired')x.db.sqlite.prepare('UPDATE enrollments SET token_expires_at=? WHERE enrollment_id=?').run(NOW,enrollment.enrollment_id);
    if(change==='foreign')body.enrollment_id=crypto.randomUUID();
    if(change==='wrong_device')body.device_id=crypto.randomUUID();
    await refused(await x.admin('/admin/v1/provisioning/issue',body));assert.equal(x.issuanceCount(),0,change);
  }
  const x=await setup(t),enrollment=await x.issued(),claim_id=crypto.randomUUID();
  const r=await x.send('/v2/enrollments/claim',{claim_id,token:enrollment.token,key:KEY,connector_version:'0.1.0'},null);assert.equal(r.status,202);const pending=await r.json();
  x.identity=pending;await refused(await x.admin('/admin/v1/provisioning/issue',x.issueBody(enrollment,'support')));assert.equal(x.issuanceCount(),0);
});

test('PROVISION unknown IDs roots hashes and environment cannot reveal another issuance or return trust bytes',async t=>{
  const x=await setup(t);await x.activate();const o=await x.issue('support');
  for(const change of [{provision_id:crypto.randomUUID()},{root_id:crypto.randomUUID()}]) {
    const response=await x.send('/v2/provisioning/status',{...x.statusBody(o),...change});await refused(response,403);
  }
  await refused(await x.send('/v2/provisioning/status',{...x.statusBody(o),bundle_hash:'f'.repeat(64)}),409);
  await refused(await x.admin('/admin/v1/provisioning/read',{...x.readBody(o),root_id:crypto.randomUUID()}),403);
  await refused(await x.admin('/admin/v1/provisioning/read',{...x.readBody(o),provision_id:crypto.randomUUID()}),403);
  x.env.ENVIRONMENT='other';await refused(await x.send('/v2/provisioning/status',x.statusBody(o)),403);
});

async function peerDevice(x,{tenant=x.s.tenant,installation=x.s.installation}={}) {
  if(!x.db.sqlite.prepare('SELECT 1 FROM tenants WHERE tenant_id=?').get(tenant)) {
    x.db.sqlite.prepare('INSERT INTO tenants VALUES(?)').run(tenant);x.contract(tenant);
    x.db.sqlite.prepare('INSERT INTO installations VALUES(?,?,?,?)').run(tenant,installation,'synthetic','Synthetic peer');
    x.db.sqlite.prepare('INSERT INTO request_limits VALUES(?,1000,1000,10000)').run(tenant);
  }
  const identity={device_id:crypto.randomUUID(),key_id:crypto.randomUUID()},claim_id=crypto.randomUUID(),enrollment_id=crypto.randomUUID(),s={tenant,installation,environment:'synthetic'};
  x.db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES(?,?,?,'synthetic','Synthetic peer','active',?)").run(tenant,identity.device_id,installation,x.now());
  x.db.sqlite.prepare("INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch) VALUES(?,?,?,1,'active',?,?,?,?,?)")
    .run(tenant,identity.device_id,identity.key_id,await encryptKey(x.env,s,identity.device_id,identity.key_id,KEY),x.env.KEK_ID,await digest(bytes(KEY)),x.now(),x.env.REALM_EPOCH);
  x.db.sqlite.prepare(`INSERT INTO enrollments(tenant_id,enrollment_id,installation_id,environment,alias,token_hash,issued_at,token_expires_at,state,claim_id,device_id,key_id,consent_revision,realm_epoch)
    VALUES(?,?,?,'synthetic','Synthetic peer',?,?,?,'active',?,?,?,?,?)`).run(tenant,enrollment_id,installation,await digest(crypto.randomUUID()),x.now(),x.now()+900000,claim_id,identity.device_id,identity.key_id,tenant==='self'?CONSENT:CUSTOMER_CONSENT,x.env.REALM_EPOCH);
  return identity;
}

test('PROVISION same installation peer and authenticated foreign tenant cannot take over an enrolled monitor root',async t=>{
  for(const foreign of [false,true]) {
    const x=await setup(t),enrollment=await x.issued(),body=x.issueBody(enrollment),o={...await ok(await x.admin('/admin/v1/provisioning/issue',body),201)};
    await x.activate(enrollment);x.env.CUSTOMER_ENABLED='true';
    if(!foreign)x.db.sqlite.prepare("UPDATE devices SET state='suspended' WHERE device_id=?").run(x.identity.device_id);
    const peer=await peerDevice(x,foreign?{tenant:'tenant-b',installation:'installation-b'}:{});
    await ok(await x.send('/v2/heartbeats',fleetHeartbeat(),peer));
    await refused(await x.send('/v2/provisioning/status',x.statusBody(o),peer),403);
    await refused(await x.send('/v2/provisioning/ack',x.ackBody(o),peer),403);assert.equal(x.ackCount(),0);
  }
});

test('PROVISION customer needs the exact installation manage grant and contract at the final CAS',async t=>{
  for(const change of ['role','grant','contract','installation']) {
    const x=await setup(t,{customer:true}),e=await x.issued(),body=x.issueBody(e);
    if(change==='installation')x.db.sqlite.prepare("INSERT INTO installations VALUES(?,'installation-other','synthetic','Synthetic other')").run(x.s.tenant);
    x.db.beforeBatch=()=>{
      if(change==='role')x.db.sqlite.prepare("UPDATE admin_memberships SET role='support_operator' WHERE tenant_id=?").run(x.s.tenant);
      if(change==='grant')x.db.sqlite.prepare("UPDATE admin_scope_grants SET revoked_at=? WHERE tenant_id=? AND permission='fleet.manage'").run(x.now(),x.s.tenant);
      if(change==='contract')x.db.sqlite.prepare("UPDATE tenant_contracts SET state='stopping' WHERE tenant_id=?").run(x.s.tenant);
      if(change==='installation')x.db.sqlite.prepare("UPDATE enrollments SET installation_id='installation-other' WHERE enrollment_id=?").run(e.enrollment_id);
    };
    const r=await x.admin('/admin/v1/provisioning/issue',body);assert.ok(r.status>=400,change);assert.equal(x.issuanceCount(),0,change);
  }
});

test('PROVISION owner source enrollment expiry and realm are rechecked before issuing any bytes',async t=>{
  for(const change of ['owner','enrollment','enrollment_realm','deadline','realm']) {
    const x=await setup(t),e=await x.issued(),body=x.issueBody(e);
    x.db.beforeBatch=()=>{
      if(change==='owner')x.db.sqlite.exec("UPDATE admin_memberships SET active=0 WHERE tenant_id='self'");
      if(change==='enrollment')x.db.sqlite.prepare("UPDATE enrollments SET state='claimed' WHERE enrollment_id=?").run(e.enrollment_id);
      if(change==='enrollment_realm')x.db.sqlite.prepare("UPDATE enrollments SET realm_epoch='synthetic-other' WHERE enrollment_id=?").run(e.enrollment_id);
      if(change==='deadline')x.advance(900001);
      if(change==='realm')x.db.sqlite.exec("UPDATE realm_settings SET quarantine=1,realm_epoch='synthetic-restored'");
    };
    const r=await x.admin('/admin/v1/provisioning/issue',body);assert.ok(r.status>=400,change);const value=await r.json();assert.equal(value.bundle,undefined,change);assert.equal(x.issuanceCount(),0,change);
  }
});

test('PROVISION current policy replacement revokes old heads and an old Worker cannot republish old authority',async t=>{
  const x=await setup(t),o=await x.issue(),oldEnv={...x.env},oldAuthority=x.db.sqlite.prepare('SELECT * FROM provision_authority').get(),next=policy();
  x.env.PROVISION_POLICY=JSON.stringify(next);await x.configure(oldAuthority.policy_hash,oldAuthority.policy_revision);
  const head=x.db.sqlite.prepare('SELECT generation,state FROM provision_heads').get();assert.equal(head.generation,2);assert.equal(head.state,'revoked');
  await refused(await x.admin('/admin/v1/provisioning/issue',o.body,{env:oldEnv}));
  const read=await ok(await x.admin('/admin/v1/provisioning/read',x.readBody(o)));assert.equal(read.bundle,null);assert.notEqual(read.status.state,'current');
  const e=await x.issued(),body=x.issueBody(e),before=x.issuanceCount(),authority=x.db.sqlite.prepare('SELECT * FROM provision_authority').get();
  x.db.beforeBatch=async()=>{x.env.PROVISION_POLICY=JSON.stringify(policy());await x.configure(authority.policy_hash,authority.policy_revision);};
  const r=await x.admin('/admin/v1/provisioning/issue',body);assert.ok(r.status>=400);assert.equal((await r.json()).bundle,undefined);assert.equal(x.issuanceCount(),before);
});

test('PROVISION ACK rechecks device epoch key claim head and authority at its commit boundary',async t=>{
  for(const change of ['credential','epoch','claim','revoke','policy','realm']) {
    const x=await setup(t);await x.activate();const o=await x.issue('support'),body=x.ackBody(o);
    x.db.beforeBatch=async()=>{
      if(change==='credential')x.db.sqlite.prepare("UPDATE device_credentials SET status='revoked' WHERE device_id=?").run(x.identity.device_id);
      if(change==='epoch')x.db.sqlite.prepare('UPDATE devices SET policy_epoch=policy_epoch+1 WHERE device_id=?').run(x.identity.device_id);
      if(change==='claim')x.db.sqlite.prepare('UPDATE enrollments SET claim_id=? WHERE enrollment_id=?').run(crypto.randomUUID(),x.enrollment.enrollment_id);
      if(change==='revoke')await ok(await x.admin('/admin/v1/provisioning/revoke',x.revokeBody(o)));
      if(change==='policy'){const a=x.db.sqlite.prepare('SELECT * FROM provision_authority').get();x.env.PROVISION_POLICY=JSON.stringify(policy());await x.configure(a.policy_hash,a.policy_revision);}
      if(change==='realm')x.db.sqlite.exec("UPDATE realm_settings SET quarantine=1,realm_epoch='synthetic-restored'");
    };
    const r=await x.send('/v2/provisioning/ack',body);assert.ok(r.status>=400,change);assert.equal((await r.json()).receipt,undefined,change);assert.equal(x.ackCount(),0,change);
  }
});

test('PROVISION import expiration prevents new ACK and authority expiration returns metadata without the bundle',async t=>{
  const x=await setup(t);await x.activate();const o=await x.issue('support'),ack=x.ackBody(o);
  for(const applied_at of [o.bundle.issued_at-1,o.bundle.import_expires_at,x.now()+300001])await refused(await x.send('/v2/provisioning/ack',{...ack,ack_id:crypto.randomUUID(),applied_at}));
  x.setTime(o.bundle.import_expires_at);await refused(await x.send('/v2/provisioning/ack',ack),409);assert.equal(x.ackCount(),0);
  x.setTime(o.bundle.expires_at);
  const read=await ok(await x.admin('/admin/v1/provisioning/read',x.readBody(o)));assert.equal(read.status.state,'expired');assert.equal(read.bundle,null);
  const status=await ok(await x.send('/v2/provisioning/status',x.statusBody(o)));assert.equal(status.status.state,'expired');assert.equal(status.status.receipt,null);assert.equal(status.bundle,undefined);
});

test('PROVISION a one-second commit round trip preserves reads ACKs and revocations with their actual SQL timestamps',async t=>{
  const x=await setup(t);await x.activate();const o=await x.issue('support');
  x.db.beforeBatch=()=>x.advance(1000);
  const read=await ok(await x.admin('/admin/v1/provisioning/read',x.readBody(o)));
  assert.equal(read.status.state,'current');same(read.bundle,o.bundle);
  assert.equal(x.db.sqlite.prepare("SELECT created_at FROM audit_events WHERE action='PROVISION_VIEWED' AND resource_id=?").get(o.bundle.provision_id).created_at,NOW+1000);
  const ack=x.ackBody(o),started=x.now();x.db.beforeBatch=()=>x.advance(1000);
  const accepted=await ok(await x.send('/v2/provisioning/ack',ack)),savedAck=x.db.sqlite.prepare('SELECT result,accepted_at,applied_at FROM provision_acks WHERE ack_id=?').get(ack.ack_id);
  assert.equal(accepted.receipt.accepted_at,started+1000);assert.equal(accepted.receipt.accepted_at,savedAck.accepted_at);
  assert.equal(accepted.receipt.applied_at,started);assert.equal(savedAck.applied_at,started);same(accepted.receipt,JSON.parse(savedAck.result));
  const revoke=x.revokeBody(o),revokeStarted=x.now();x.db.beforeBatch=()=>x.advance(1000);
  const revoked=await ok(await x.admin('/admin/v1/provisioning/revoke',revoke)),savedRevoke=x.db.sqlite.prepare('SELECT result,revoked_at FROM provision_revocations WHERE revoke_id=?').get(revoke.revoke_id);
  assert.equal(revoked.revoked_at,revokeStarted+1000);assert.equal(revoked.revoked_at,savedRevoke.revoked_at);same(revoked,JSON.parse(savedRevoke.result));
  assert.equal(x.ackCount(),1);assert.equal(x.db.sqlite.prepare('SELECT state FROM provision_heads').get().state,'revoked');
});

test('PROVISION the round-trip allowance cannot admit a new ACK at the import deadline',async t=>{
  const x=await setup(t);await x.activate();const o=await x.issue('support');x.setTime(o.bundle.import_expires_at-1000);
  const ack=x.ackBody(o),before=x.budgets();assert.ok(ack.applied_at<o.bundle.import_expires_at);
  x.db.beforeBatch=()=>x.advance(1000);
  await refused(await x.send('/v2/provisioning/ack',ack),409);
  assert.equal(x.now(),o.bundle.import_expires_at);assert.equal(x.ackCount(),0);assert.deepEqual(x.budgets(),before);
});

test('PROVISION expiry reached during a round trip hides exported bytes and refuses even a saved ACK replay',async t=>{
  for(const action of ['read','ack-replay']) {
    const short=policy();for(const pin of short.profiles.find(p=>p.profile_id==='support').pins)pin.expires_at=NOW+3000;
    const x=await setup(t,{policyValue:short});await x.activate();const o=await x.issue('support'),ack=x.ackBody(o);
    assert.equal(o.bundle.expires_at,NOW+3000);
    if(action==='ack-replay')await ok(await x.send('/v2/provisioning/ack',ack));
    x.setTime(o.bundle.expires_at-1000);const before=x.budgets();x.db.beforeBatch=()=>x.advance(1000);
    if(action==='read') {
      const read=await ok(await x.admin('/admin/v1/provisioning/read',x.readBody(o)));assert.equal(read.status.state,'expired');assert.equal(read.bundle,null);
      assert.equal(x.ackCount(),0);
    }else {
      await refused(await x.send('/v2/provisioning/ack',ack),409);assert.equal(x.ackCount(),1);assert.deepEqual(x.budgets(),before);
      assert.equal(JSON.parse(x.db.sqlite.prepare('SELECT result FROM provision_acks').get().result).accepted_at,NOW);
    }
    assert.equal(x.now(),o.bundle.expires_at);
  }
});

test('PROVISION a commit outside the five-second allocation window still refuses publication',async t=>{
  for(const drift of [-1000,6000]) {
    const x=await setup(t),o=await x.issue(),before=x.budgets();x.db.beforeBatch=()=>x.advance(drift);
    await refused(await x.admin('/admin/v1/provisioning/read',x.readBody(o)),409);assert.deepEqual(x.budgets(),before);
    assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM audit_events WHERE action='PROVISION_VIEWED'").get().n,0);
  }
});

test('PROVISION revoked issuance is never exported again and generations distinguish stale issuance from current head',async t=>{
  const x=await setup(t),first=await x.issue(),revoke=await ok(await x.admin('/admin/v1/provisioning/revoke',x.revokeBody(first)));
  assert.equal(revoke.generation,2);
  const old=await ok(await x.admin('/admin/v1/provisioning/read',x.readBody(first)));assert.equal(old.status.state,'revoked');assert.equal(old.bundle,null);
  await refused(await x.admin('/admin/v1/provisioning/issue',first.body));
  const body=x.issueBody({enrollment_id:first.body.enrollment_id},'monitor',{root_id:first.bundle.root_id,expected_generation:2,expected_provision_id:first.bundle.provision_id});
  const next=await ok(await x.admin('/admin/v1/provisioning/issue',body),201);assert.equal(next.bundle.generation,3);assert.equal(next.bundle.previous_provision_id,first.bundle.provision_id);
  const prior=await ok(await x.admin('/admin/v1/provisioning/read',x.readBody(first)));assert.equal(prior.bundle,null);assert.equal(prior.status.generation,1);assert.equal(prior.status.current_generation,3);assert.equal(prior.status.current_provision_id,next.bundle.provision_id);
  await refused(await x.admin('/admin/v1/provisioning/issue',{...body,issue_id:crypto.randomUUID(),expected_generation:1}),409);
});

test('PROVISION a concurrent head winner admits one issue while same ID requests converge on its saved bundle',async t=>{
  for(const identical of [false,true]) {
    const x=await setup(t),e=await x.issued(),body=x.issueBody(e),raw=JSON.stringify(await x.adminPayload(body)),other=identical?body:{...body,issue_id:crypto.randomUUID()};
    let winner;x.db.beforeBatch=async()=>{winner=await ok(await x.admin('/admin/v1/provisioning/issue',other,{raw:identical?raw:undefined}),201);};
    const response=await x.admin('/admin/v1/provisioning/issue',body,{raw});
    if(identical)same(await ok(response),winner);else await refused(response,409);
    assert.equal(x.issuanceCount(),1);assert.equal(x.db.sqlite.prepare('SELECT generation,provision_id FROM provision_heads').get().provision_id,winner.bundle.provision_id);
  }
});

test('PROVISION DB and audit failure leave no issuance ACK revocation or successful dedicated counter',async t=>{
  for(const kind of ['issue','ack','revoke'])for(const audit of [false,true]) {
    const x=await setup(t);await x.activate();const o=kind==='issue'?null:await x.issue('support'),before=x.budgets();
    const body=kind==='issue'?x.issueBody(x.enrollment,'support'):kind==='ack'?x.ackBody(o):x.revokeBody(o);
    x.db.failSQL=audit?/INSERT INTO audit_events/:new RegExp('INSERT INTO provision_'+({issue:'issuances',ack:'acks',revoke:'revocations'}[kind]));
    const r=kind==='ack'?await x.send('/v2/provisioning/ack',body):await x.admin('/admin/v1/provisioning/'+kind,body);
    assert.equal(r.status,503,kind+'/'+audit);assert.deepEqual(x.budgets(),before,kind+'/'+audit);
    assert.equal(x.issuanceCount(),kind==='issue'?0:1);assert.equal(x.ackCount(),0);assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM provision_revocations').get().n,0);
    if(o)assert.equal(x.db.sqlite.prepare('SELECT state FROM provision_heads').get().state,'active');
  }
});

test('PROVISION DB receipts are immutable and head generation cannot rewind rebind or delete a tombstone',async t=>{
  const x=await setup(t);await x.activate();const o=await x.issue('support');await ok(await x.send('/v2/provisioning/ack',x.ackBody(o)));await ok(await x.admin('/admin/v1/provisioning/revoke',x.revokeBody(o)));
  for(const [table,column]of [['provision_issuances','bundle_hash'],['provision_acks','request_hash'],['provision_revocations','request_hash'],['provision_authority_receipts','policy_hash']]) {
    assert.throws(()=>x.db.sqlite.prepare('UPDATE '+table+' SET '+column+'=?').run('e'.repeat(64)),/PROVISION_IMMUTABLE/);
    assert.throws(()=>x.db.sqlite.prepare('DELETE FROM '+table).run(),/PROVISION_IMMUTABLE/);
  }
  for(const [sql,args]of [['UPDATE provision_heads SET generation=1',[]],["UPDATE provision_heads SET state='active',generation=3",[]],['UPDATE provision_heads SET root_id=?,generation=3',[crypto.randomUUID()]],['UPDATE provision_heads SET provision_id=?,generation=3',[crypto.randomUUID()]],['DELETE FROM provision_heads',[]]])assert.throws(()=>x.db.sqlite.prepare(sql).run(...args),/PROVISION_|constraint/i);
  assert.equal(x.db.sqlite.prepare('SELECT generation,state FROM provision_heads').get().generation,2);
});

test('PROVISION installation issue quota cannot be avoided by choosing another root and does not charge heartbeat budgets',async t=>{
  const x=await setup(t),enrollment=await x.issued(),baseline=x.budgets();
  for(let i=0;i<10;i++)await ok(await x.admin('/admin/v1/provisioning/issue',x.issueBody(enrollment)),201);
  await refused(await x.admin('/admin/v1/provisioning/issue',x.issueBody(enrollment)),409);assert.equal(x.issuanceCount(),10);
  assert.deepEqual(x.budgets().filter(r=>r.resource==='fleet'),baseline.filter(r=>r.resource==='fleet'));
  await x.activate(enrollment);const before=x.db.sqlite.prepare("SELECT bucket,count FROM admission_usage WHERE resource='fleet' ORDER BY bucket").all();
  await ok(await x.send('/v2/heartbeats',fleetHeartbeat()));
  const after=x.db.sqlite.prepare("SELECT bucket,count FROM admission_usage WHERE resource='fleet' ORDER BY bucket").all();
  assert.equal(after.length,2);assert.deepEqual(after.map(row=>({...row})),before.map(row=>({...row,count:row.count+1})));
});

test('PROVISION root profile read and status share a bounded fresh metadata budget with receipt replay outside that count',async t=>{
  const x=await setup(t);await x.activate();const o=await x.issue('support'),ack=x.ackBody(o),saved=await ok(await x.send('/v2/provisioning/ack',ack));
  const before=x.budgets();same(await ok(await x.send('/v2/provisioning/ack',ack)),saved);assert.deepEqual(x.budgets(),before);
  for(let i=0;i<30;i++){await ok(await x.admin('/admin/v1/provisioning/read',x.readBody(o)));await ok(await x.send('/v2/provisioning/status',x.statusBody(o,ack.local_receipt_id)));}
  await refused(await x.admin('/admin/v1/provisioning/read',x.readBody(o)),409);await refused(await x.send('/v2/provisioning/status',x.statusBody(o,ack.local_receipt_id)),409);
  same(await ok(await x.send('/v2/provisioning/ack',ack)),saved);
});

test('PROVISION ACK success quota is ten per root profile and exact retransmission does not spend another slot',async t=>{
  const x=await setup(t);await x.activate();const o=await x.issue('support'),first=x.ackBody(o),receipt=await ok(await x.send('/v2/provisioning/ack',first));
  for(let i=1;i<10;i++)await ok(await x.send('/v2/provisioning/ack',x.ackBody(o)));
  await refused(await x.send('/v2/provisioning/ack',x.ackBody(o)),409);assert.equal(x.ackCount(),10);
  same(await ok(await x.send('/v2/provisioning/ack',first)),receipt);assert.equal(x.ackCount(),10);
});

test('PROVISION shared global admission refusal leaves heartbeat reserved counters and all issuance state unchanged',async t=>{
  const x=await setup(t),enrollment=await x.issued(),before=x.budgets();x.db.sqlite.exec('UPDATE global_request_limits SET day_limit=1,month_limit=1');
  for(const bucket of [new Date(NOW).toISOString().slice(0,10),new Date(NOW).toISOString().slice(0,7)])x.db.sqlite.prepare('INSERT INTO global_admission_usage(bucket,count) VALUES(?,1) ON CONFLICT(bucket) DO UPDATE SET count=1').run(bucket);
  const r=await x.admin('/admin/v1/provisioning/issue',x.issueBody(enrollment));await refused(r,429);assert.equal(x.issuanceCount(),0);assert.deepEqual(x.budgets(),before);
});

async function currentDeviceAuth(x,o,options={}) {
  const body=x.statusBody(o),raw=new TextEncoder().encode(JSON.stringify(body));
  const request=await fleetRequest('/v2/provisioning/status',body,x.identity,{now:x.now(),...options});
  const auth=await verifyDevice(request,raw,x.env,x.s,x.repo,x.now());
  auth.allowed="d.state='active' AND c.status='active'";return auth;
}

test('PROVISION optional support and restart gates each require their own current profile ACK',async t=>{
  const x=await setup(t);await x.activate();const support=await x.issue('support'),auth=await currentDeviceAuth(x,support);
  await assert.rejects(provisionDeviceGuard(x.env,x.s,x.repo,auth,'support'));
  await ok(await x.send('/v2/provisioning/ack',x.ackBody(support)));
  const allowed=await provisionDeviceGuard(x.env,x.s,x.repo,auth,'support');assert.ok(allowed.sql.length>0);
  assert.equal(allowed.args.length,1);assert.match(allowed.sql,/json_each\(\?\) provision_binding/);
  await assert.rejects(provisionDeviceGuard(x.env,x.s,x.repo,auth,'restart'));
  const restart=await x.issue('restart');await ok(await x.send('/v2/provisioning/ack',x.ackBody(restart)));
  await provisionDeviceGuard(x.env,x.s,x.repo,auth,'restart');
  await ok(await x.admin('/admin/v1/provisioning/revoke',x.revokeBody(support)));await assert.rejects(provisionDeviceGuard(x.env,x.s,x.repo,auth,'support'));
  await provisionDeviceGuard(x.env,x.s,x.repo,auth,'restart');
  const legacy={...x.env};delete legacy.PROVISION_ENABLED;delete legacy.PROVISION_POLICY;
  await assert.rejects(provisionDeviceGuard(legacy,x.s,x.repo,auth,'support'),e=>e.status===403);
  const fresh=await setup(t,{configured:false}),unchanged=await provisionDeviceGuard(legacy,fresh.s,fresh.repo,auth,'support');
  assert.match(unchanged.sql,/NOT EXISTS.*provision_authority/);
  fresh.db.beforeBatch=()=>fresh.configure(null,null,crypto.randomUUID());
  await assert.rejects(fresh.repo.commit(fresh.s.tenant,crypto.randomUUID(),fresh.now(),'legacy_authority_race',unchanged.sql,unchanged.args,[]),e=>e.status===409);
  assert.equal(fresh.db.sqlite.prepare("SELECT COUNT(*) n FROM request_commits WHERE result='legacy_authority_race'").get().n,0);
});

for(const profile of ['monitor','support','restart'])for(const afterDeadline of [false,true])
test(`PROVISION ${profile} real key rotation preserves old ACK and restores current-key ACK by explicit renewal ${afterDeadline?'after':'within'} the old import window`,async t=>{
  const x=await setup(t);let first;
  if(profile==='monitor') {
    const enrollment=await x.issued(),body=x.issueBody(enrollment);
    first={body,...await ok(await x.admin('/admin/v1/provisioning/issue',body),201)};
    await x.activate(enrollment);
  } else {
    await x.activate();first=await x.issue(profile);
  }
  const ack=x.ackBody(first),saved=await ok(await x.send('/v2/provisioning/ack',ack));
  same(await ok(await x.send('/v2/provisioning/ack',ack)),saved);
  const priorKey=x.identity.key_id,priorEpoch=x.db.sqlite.prepare('SELECT policy_epoch FROM devices WHERE device_id=?').get(x.identity.device_id).policy_epoch;
  const rotation_id=crypto.randomUUID(),key='b7'.repeat(32);
  const prepared=await ok(await x.send('/v2/keys/prepare',{rotation_id,key}));
  x.identity={...x.identity,key_id:prepared.key_id};
  await ok(await x.send('/v2/keys/commit',{rotation_id},x.identity,{key}));
  assert.notEqual(x.identity.key_id,priorKey);
  assert.equal(x.db.sqlite.prepare('SELECT policy_epoch FROM devices WHERE device_id=?').get(x.identity.device_id).policy_epoch,priorEpoch+1);
  if(afterDeadline)x.setTime(first.bundle.import_expires_at);

  // Real rotation advances the device epoch. A monitor replay still returns only its immutable historical receipt.
  if(profile==='monitor') {
    same(await ok(await x.send('/v2/provisioning/ack',ack,x.identity,{key})),saved);
    assert.equal(saved.receipt.key_id,priorKey);
    await refused(await x.send('/v2/provisioning/ack',{...ack,ack_id:crypto.randomUUID()},x.identity,{key}),409);
  } else {
    const auth=await currentDeviceAuth(x,first,{key});
    await assert.rejects(provisionDeviceGuard(x.env,x.s,x.repo,auth,profile),e=>e.status===403);
    await refused(await x.send('/v2/provisioning/ack',ack,x.identity,{key}),403);
    await refused(await x.send('/v2/provisioning/status',x.statusBody(first,ack.local_receipt_id),x.identity,{key}),403);
  }
  assert.equal(x.ackCount(),1);
  await ok(await x.send('/v2/heartbeats',fleetHeartbeat({observed_at:new Date(x.now()).toISOString().replace('.000Z','Z')}),x.identity,{key}));

  const body={...first.body,issue_id:crypto.randomUUID(),expected_generation:first.bundle.generation,
    expected_provision_id:first.bundle.provision_id};
  const renewed=await ok(await x.admin('/admin/v1/provisioning/issue',body),201);
  assert.equal(renewed.bundle.generation,first.bundle.generation+1);
  assert.equal(renewed.bundle.previous_provision_id,first.bundle.provision_id);
  assert.equal(renewed.bundle.root_id,first.bundle.root_id);
  assert.equal(renewed.bundle.enrollment_id,first.bundle.enrollment_id);
  if(profile!=='monitor') {
    assert.equal(renewed.bundle.device_epoch,priorEpoch+1);
    await assert.rejects(provisionDeviceGuard(x.env,x.s,x.repo,await currentDeviceAuth(x,renewed,{key}),profile),e=>e.status===403);
  }
  const freshAck=x.ackBody(renewed),fresh=await ok(await x.send('/v2/provisioning/ack',freshAck,x.identity,{key}));
  assert.notEqual(freshAck.local_receipt_id,ack.local_receipt_id);
  assert.equal(fresh.receipt.key_id,x.identity.key_id);
  same(await ok(await x.send('/v2/provisioning/ack',freshAck,x.identity,{key})),fresh);
  assert.equal(x.ackCount(),2);
  same(JSON.parse(x.db.sqlite.prepare('SELECT result FROM provision_acks WHERE ack_id=?').get(ack.ack_id).result),saved.receipt);
  if(profile!=='monitor')await provisionDeviceGuard(x.env,x.s,x.repo,await currentDeviceAuth(x,renewed,{key}),profile);
});

test('PROVISION a previously read support gate must still reject revocation at its enclosing operation CAS',async t=>{
  const x=await setup(t);await x.activate();const o=await x.issue('support');await ok(await x.send('/v2/provisioning/ack',x.ackBody(o)));
  const auth=await currentDeviceAuth(x,o),guard=await provisionDeviceGuard(x.env,x.s,x.repo,auth,'support');
  x.db.beforeBatch=async()=>{await ok(await x.admin('/admin/v1/provisioning/revoke',x.revokeBody(o)));};
  await assert.rejects(x.repo.commit(x.s.tenant,crypto.randomUUID(),x.now(),'synthetic_gate_probe',guard.sql,guard.args,[],{auth}),e=>e.status===409);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM request_commits WHERE result='synthetic_gate_probe'").get().n,0);
});

test('PROVISION policy revisions cannot be reused after another policy and Console origin drift closes the authority',async t=>{
  const x=await setup(t),old=clone(x.policy);
  await assert.rejects(x.configure(null,null,crypto.randomUUID()),e=>e.status===409);
  const before=x.db.sqlite.prepare('SELECT policy_hash,policy_revision FROM provision_authority').get();
  const changed=policy();x.env.PROVISION_POLICY=JSON.stringify(changed);
  await x.configure(before.policy_hash,before.policy_revision);
  const current=x.db.sqlite.prepare('SELECT policy_hash,policy_revision FROM provision_authority').get();
  x.env.PROVISION_POLICY=JSON.stringify(old);
  await assert.rejects(x.configure(current.policy_hash,current.policy_revision),e=>e.status===409);
  x.env.PROVISION_POLICY=JSON.stringify(changed);
  const environment={...x.env,CONSOLE_HOST:'other-console.invalid'};
  await assert.rejects(configureProvisionAuthority(environment,x.repo,{expected_policy_hash:current.policy_hash,expected_policy_revision:current.policy_revision,approval_id:crypto.randomUUID()}),e=>e.status===409);
});

test('PROVISION an unused monitor root cannot be reassigned to another unused enrollment but its original enrollment may renew',async t=>{
  const x=await setup(t),a=await x.issued(),initial=x.issueBody(a),first=await ok(await x.admin('/admin/v1/provisioning/issue',initial),201),b=await x.issued();
  const next={...initial,issue_id:crypto.randomUUID(),expected_generation:1,expected_provision_id:first.bundle.provision_id},before=x.budgets();
  await refused(await x.admin('/admin/v1/provisioning/issue',{...next,enrollment_id:b.enrollment_id}),403);
  assert.equal(x.issuanceCount(),1);assert.deepEqual(x.budgets(),before);
  const head=x.db.sqlite.prepare('SELECT provision_id,generation,state FROM provision_heads').get();
  assert.equal(head.provision_id,first.bundle.provision_id);assert.equal(head.generation,1);assert.equal(head.state,'active');
  const renewed=await ok(await x.admin('/admin/v1/provisioning/issue',next),201);
  assert.equal(renewed.bundle.enrollment_id,a.enrollment_id);assert.equal(renewed.bundle.root_id,first.bundle.root_id);
  assert.equal(renewed.bundle.generation,2);assert.equal(renewed.bundle.previous_provision_id,first.bundle.provision_id);
  for(const e of [a,b])assert.equal(x.db.sqlite.prepare('SELECT state FROM enrollments WHERE enrollment_id=?').get(e.enrollment_id).state,'issued');
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM devices').get().n,0);assert.equal(x.ackCount(),0);
});

test('PROVISION monitor renewal keeps the same independently chosen root and enrollment after device registration',async t=>{
  const x=await setup(t),e=await x.issued(),initial=x.issueBody(e),first=await ok(await x.admin('/admin/v1/provisioning/issue',initial),201);
  await x.activate(e);
  const next={...initial,issue_id:crypto.randomUUID(),expected_generation:1,expected_provision_id:first.bundle.provision_id};
  const renewed=await ok(await x.admin('/admin/v1/provisioning/issue',next),201);
  assert.equal(renewed.bundle.generation,2);assert.equal(renewed.bundle.previous_provision_id,first.bundle.provision_id);
  assert.equal(renewed.bundle.device_id,null);assert.equal(renewed.bundle.root_id,first.bundle.root_id);
  await ok(await x.send('/v2/provisioning/ack',x.ackBody(renewed)));
  await refused(await x.admin('/admin/v1/provisioning/issue',{...next,issue_id:crypto.randomUUID(),root_id:crypto.randomUUID(),expected_generation:0,expected_provision_id:null}));
});

test('PROVISION Console exposes scoped individual distribution controls with CSP and a public exact-byte export',async t=>{
  const x=await setup(t);await x.issue();
  const r=await x.console.fetch(new Request('https://console.invalid/provisioning',{headers:{'cf-access-jwt-assertion':x.jwt.jwt}}),x.env);
  assert.equal(r.status,200);const text=await r.text();
  assert.match(text,/Macで作成したroot ID/);assert.match(text,/data-provision="true"/);assert.match(text,/sdc.provision.issue.v1/);
  assert.match(text,/provision-download/);assert.match(text,/aria-label="発行した公開設定JSON"/);assert.doesNotMatch(text,/style="/);
  assert.match(r.headers.get('content-security-policy'),/default-src 'none'/);assert.equal(r.headers.get('cache-control'),'no-store');
  const revoked={...x.env,PROVISION_ENABLED:'false'};
  const no=await x.console.fetch(new Request('https://console.invalid/provisioning',{headers:{'cf-access-jwt-assertion':x.jwt.jwt}}),revoked);assert.equal(no.status,403);
});
