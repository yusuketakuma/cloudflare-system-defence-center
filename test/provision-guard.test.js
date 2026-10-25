import test from 'node:test';
import assert from 'node:assert/strict';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetRequest } from './support.js';
import { digest } from '../src/security.js';
import { FleetRepository } from '../fleet/repository.js';
import { encryptKey, bytes } from '../fleet/crypto.js';
import { createIngest } from '../fleet/ingest.js';
import { configureProvisionAuthority, provisionAdminMutation } from '../fleet/provision.js';
import { createSupportBroker, supportAdminMutation } from '../fleet/support/broker.js';
import { SUPPORT_CONSENT, CAPABILITY_REVISION } from '../fleet/support/contracts.js';
import { verifySupportEnvelope } from '../fleet/support/signatures.js';

// Synthetic self-only integration. Keys remain ephemeral; no provider or owner is run.
const DAY=86400000,ISSUER='https://synthetic.cloudflareaccess.com';
const b64=value=>Buffer.from(value).toString('base64url');
const keyPromise=crypto.subtle.generateKey({name:'RSA-PSS',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']).then(async pair=>({
  privateKey:b64(await crypto.subtle.exportKey('pkcs8',pair.privateKey)),
  keys:[{kid:'synthetic-support-guard',spki:b64(await crypto.subtle.exportKey('spki',pair.publicKey)),purposes:['operation','execution-grant','consent-preview'],not_before:NOW-DAY,expires_at:NOW+10*DAY}],
}));
async function ok(response,status=200) {
  assert.equal(response.status,status,JSON.stringify(await response.clone().json()));
  const {request_id,...body}=await response.json();return body;
}
async function refused(response,status) {
  assert.equal(response.status,status,JSON.stringify(await response.clone().json()));
  const body=await response.json();
  for(const key of ['operation','grant','registration'])assert.equal(body[key],undefined);
  return body;
}

// Bounded adaptation of support-operations.test.js setup; never import its test module.
async function setup(t) {
  const db=fleetDatabase();t.after(()=>db.close());let now=NOW;db.clock=()=>now;
  const signing=await keyPromise,env={...fleetEnv(db),CUSTOMER_ENABLED:'true',SUPPORT_ENABLED:'true',SUPPORT_HOST:'support.invalid',REALM_EPOCH:'synthetic-provision-guard',
    SUPPORT_SIGNING_KID:'synthetic-support-guard',SUPPORT_PRIVATE_KEY:signing.privateKey,SUPPORT_PINNED_KEYS:JSON.stringify(signing.keys)};
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run(env.REALM_EPOCH);
  db.sqlite.exec('INSERT INTO global_request_limits VALUES(1,10000,100000)');
  const s={tenant:'self',installation:'self',environment:'synthetic'},admin={issuer:ISSUER,subject:'synthetic-owner',expiresAt:NOW+10*DAY,csrfExpiresAt:NOW+10*DAY};
  const identity={device_id:crypto.randomUUID(),key_id:crypto.randomUUID()},enrollmentId=crypto.randomUUID();
  db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,'self','synthetic','Synthetic','active',?)").run(identity.device_id,NOW);
  db.sqlite.prepare(`INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch)
    VALUES('self',?,?,1,'active',?,?,?,?,?)`).run(identity.device_id,identity.key_id,await encryptKey(env,s,identity.device_id,identity.key_id,KEY),env.KEK_ID,await digest(bytes(KEY)),NOW,env.REALM_EPOCH);
  db.sqlite.prepare(`INSERT INTO enrollments(tenant_id,enrollment_id,installation_id,environment,alias,token_hash,issued_at,token_expires_at,state,claim_id,device_id,key_id,pending_expires_at,consent_revision,realm_epoch)
    VALUES('self',?,'self','synthetic','Synthetic',?,?,?,'active',?,?,?,?,'sdc-consent-v1',?)`).run(enrollmentId,'f'.repeat(64),NOW,NOW+DAY,crypto.randomUUID(),identity.device_id,identity.key_id,NOW-1,env.REALM_EPOCH);
  const repo=new FleetRepository(db,()=>now,{globalLimits:true}),broker=createSupportBroker(()=>now),ingest=createIngest(()=>now);
  const x={db,env,s,repo,admin,identity,signing,enrollmentId,now:()=>now};
  x.mutate=(path,body)=>supportAdminMutation('/admin/v1/support/'+path,body,env,s,repo,{...admin},crypto.randomUUID(),now);
  x.send=async(path,body)=>broker.fetch(await fleetRequest('/v2/support/'+path,body,identity,{now,host:'support.invalid'}),env);
  x.open=async()=>{const caseId=crypto.randomUUID();await x.mutate('cases/open',{case_id:caseId,device_id:identity.device_id,product:'hermes-mcs',purpose_code:'HEALTH_CHECK'});return caseId;};
  x.consent=caseId=>x.mutate('cases/consent',{consent_id:crypto.randomUUID(),case_id:caseId,case_epoch:1,consent_revision:SUPPORT_CONSENT,diagnostic_ids:['runtime.status.v1'],local_consent_epoch:1});
  x.accept=async caseId=>{
    const preview=await ok(await x.send('cases/preview',{schema_version:'sdc.support.v1',preview_id:crypto.randomUUID(),case_id:caseId}));
    const payload=JSON.parse(Buffer.from(preview.preview.payload,'base64url').toString('utf8'));
    const body={schema_version:'sdc.support.v1',accept_id:crypto.randomUUID(),preview_id:payload.preview_id,consent_binding_hash:payload.consent_binding_hash,local_consent_epoch:payload.local_consent_epoch,local_receipt_id:crypto.randomUUID()};
    await ok(await x.send('cases/accept',body));return body;
  };
  x.ready=async()=>{
    const caseId=await x.open();await x.consent(caseId);await x.accept(caseId);const operationId=crypto.randomUUID();
    const proposed=await x.mutate('operations/propose',{operation_id:operationId,case_id:caseId,device_id:identity.device_id,case_epoch:1,local_consent_epoch:1,diagnostic_id:'runtime.status.v1'});
    await x.mutate('operations/approve',{operation_id:operationId,approval_id:crypto.randomUUID(),intent_hash:proposed.data.intent_hash});
    return {caseId,operationId,payloadHash:db.sqlite.prepare('SELECT payload_hash FROM support_operations WHERE operation_id=?').get(operationId).payload_hash};
  };
  x.poll=caseId=>({schema_version:'sdc.support.v1',poll_id:crypto.randomUUID(),case_id:caseId,capability_revision:CAPABILITY_REVISION,local_consent_epoch:1});
  x.admission=o=>({schema_version:'sdc.support.v1',admission_id:crypto.randomUUID(),operation_id:o.operationId,payload_hash:o.payloadHash,receipt_id:crypto.randomUUID(),local_consent_epoch:1,owner_generation:'f'.repeat(32)});
  x.admit=async o=>{await ok(await x.send('requests/poll',x.poll(o.caseId)));const body=x.admission(o);await ok(await x.send('operations/admit',body));return body;};
  x.grant=a=>({schema_version:'sdc.support.v1',grant_request_id:crypto.randomUUID(),operation_id:a.operation_id,payload_hash:a.payload_hash,receipt_id:a.receipt_id,admission_id:a.admission_id});
  x.provisionAdmin=(kind,body)=>provisionAdminMutation('/admin/v1/provisioning/'+kind,body,env,s,repo,{...admin},crypto.randomUUID(),now);
  x.configure=async()=>{
    env.PROVISION_ENABLED='true';env.PROVISION_POLICY=JSON.stringify({schema_version:'sdc.provision.policy.v1',issuer_ref:'synthetic-console',policy_revision:crypto.randomUUID(),channel_ref:'authenticated-console-manual-v1',profiles:[
      {profile_id:'support',origin:'https://support.invalid',audience:env.AUDIENCE,pins:signing.keys},
      {profile_id:'restart',origin:'https://support.invalid',audience:env.AUDIENCE,pins:signing.keys.map(key=>({...key,purposes:['restart-operation','restart-execution-grant','restart-consent-preview']}))},
    ]});
    await configureProvisionAuthority(env,repo,{expected_policy_hash:null,expected_policy_revision:null,approval_id:crypto.randomUUID()});
  };
  x.issue=async(profile='support')=>{
    const result=await x.provisionAdmin('issue',{schema_version:'sdc.provision.issue.v1',issue_id:crypto.randomUUID(),root_id:crypto.randomUUID(),profile_id:profile,enrollment_id:enrollmentId,device_id:identity.device_id,expected_generation:0,expected_provision_id:null});
    assert.equal(result.status,201);return result.data;
  };
  x.ack=async issued=>{
    const body={schema_version:'sdc.provision.ack.v1',ack_id:crypto.randomUUID(),provision_id:issued.bundle.provision_id,root_id:issued.bundle.root_id,bundle_hash:issued.bundle_hash,local_receipt_id:crypto.randomUUID(),applied_at:now};
    return ok(await ingest.fetch(await fleetRequest('/v2/provisioning/ack',body,identity,{now,host:env.INGEST_HOST}),env));
  };
  x.revoke=issued=>x.provisionAdmin('revoke',{schema_version:'sdc.provision.revoke.v1',revoke_id:crypto.randomUUID(),provision_id:issued.bundle.provision_id,root_id:issued.bundle.root_id,bundle_hash:issued.bundle_hash,expected_generation:issued.bundle.generation});
  x.operation=o=>db.sqlite.prepare('SELECT state,grant_id,grant_request_id,grant_envelope FROM support_operations WHERE operation_id=?').get(o.operationId);
  return x;
}

test('PROVISION Broker issued support without ACK cannot publish poll admission or a grant',async t=>{
  const x=await setup(t),o=await x.ready();await x.configure();await x.issue();const admission=x.admission(o);
  await refused(await x.send('requests/poll',x.poll(o.caseId)),403);
  await refused(await x.send('operations/admit',admission),403);
  await refused(await x.send('operations/grant',x.grant(admission)),403);
  assert.equal(x.operation(o).state,'approved');assert.equal(x.operation(o).grant_id,null);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM provision_acks').get().n,0);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_device_requests').get().n,0);
});

test('PROVISION Broker current support ACK permits the real poll admit and one-use signed grant',async t=>{
  const x=await setup(t),o=await x.ready();await x.configure();const issued=await x.issue(),ack=await x.ack(issued);
  assert.equal(ack.receipt.device_id,x.identity.device_id);assert.equal(ack.receipt.bundle_hash,issued.bundle_hash);
  const polled=await ok(await x.send('requests/poll',x.poll(o.caseId)));
  await verifySupportEnvelope(polled.operation,{purpose:'operation',keys:x.signing.keys,now:x.now(),expected:{device_id:x.identity.device_id,case_id:o.caseId,operation_id:o.operationId}});
  const admission=await x.admit(o),body=x.grant(admission);let grantBindings=null;
  x.db.beforeBatch=statements=>{
    grantBindings=statements.map(statement=>statement.args.length);
    for(const count of grantBindings)assert.ok(count<=100,`The real grant statement binds ${count} parameters; D1 permits at most 100`);
    const primary=statements.find(statement=>statement.sql.includes('INSERT INTO request_commits'));
    assert.ok(primary);assert.match(primary.sql,/json_each\(\?\) provision_binding/);
  };
  const first=await ok(await x.send('operations/grant',body));assert.ok(grantBindings?.length);assert.ok(Math.max(...grantBindings)>0);
  const grant=await verifySupportEnvelope(first.grant,{purpose:'execution-grant',keys:x.signing.keys,now:x.now(),expected:{operation_id:o.operationId,receipt_id:admission.receipt_id,admission_id:admission.admission_id,owner_generation:admission.owner_generation}});
  assert.equal(x.operation(o).state,'grant_consumed');assert.equal(x.operation(o).grant_id,grant.grant_id);
  assert.deepEqual(await ok(await x.send('operations/grant',body)),first);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM audit_events WHERE action='SUPPORT_GRANT_CONSUMED'").get().n,1);
});

test('PROVISION Broker grant CAS rechecks support revocation after its initial guard',async t=>{
  const x=await setup(t),o=await x.ready();await x.configure();const issued=await x.issue();await x.ack(issued);const admission=await x.admit(o);
  let revoked=false;x.db.beforeBatch=async()=>{assert.equal((await x.revoke(issued)).status,200);revoked=true;};
  await refused(await x.send('operations/grant',x.grant(admission)),409);assert.equal(revoked,true);
  const row=x.operation(o);assert.equal(row.state,'locally_admitted');assert.equal(row.grant_id,null);assert.equal(row.grant_request_id,null);assert.equal(row.grant_envelope,null);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM support_device_requests WHERE kind='grant'").get().n,0);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM audit_events WHERE action='SUPPORT_GRANT_CONSUMED'").get().n,0);
});

test('PROVISION Broker consumed receipt still accepts null reconciliation after revoke without issuing another grant',async t=>{
  const x=await setup(t),o=await x.ready();await x.configure();const issued=await x.issue();await x.ack(issued);const admission=await x.admit(o),grantBody=x.grant(admission);
  await ok(await x.send('operations/grant',grantBody));const originalGrant=x.operation(o).grant_id;assert.ok(originalGrant);
  assert.equal((await x.revoke(issued)).status,200);
  const report={schema_version:'sdc.support.v1',report_id:crypto.randomUUID(),operation_id:o.operationId,payload_hash:o.payloadHash,receipt_id:admission.receipt_id,state_revision:1,state:'unknown',observed_at:x.now(),result:null};
  const received=await ok(await x.send('operations/report',report));assert.equal(received.state,'unknown');
  const status=await ok(await x.send('operations/status',{schema_version:'sdc.support.v1',status_id:crypto.randomUUID(),operation_id:o.operationId,payload_hash:o.payloadHash,receipt_id:admission.receipt_id,report_id:report.report_id}));
  assert.deepEqual(status.operation,{state:'unknown',state_revision:1});assert.deepEqual(status.report,{body_hash:await digest(JSON.stringify(report)),state:'unknown',state_revision:1});
  await refused(await x.send('operations/grant',grantBody),403);
  await refused(await x.send('operations/grant',x.grant(admission)),403);
  await refused(await x.send('requests/poll',x.poll(o.caseId)),403);
  await assert.rejects(x.mutate('operations/propose',{operation_id:crypto.randomUUID(),case_id:o.caseId,device_id:x.identity.device_id,case_epoch:1,local_consent_epoch:1,diagnostic_id:'runtime.status.v1'}));
  assert.equal(x.operation(o).grant_id,originalGrant);assert.equal(x.operation(o).state,'unknown');
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_operations').get().n,1);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_diagnostic_results').get().n,0);
  assert.equal(x.db.sqlite.prepare("SELECT COUNT(*) n FROM support_device_requests WHERE kind='grant'").get().n,1);
});

test('PROVISION Broker restart guard survives the handler realmGuard replacement and refuses a revoked CAS',async t=>{
  const x=await setup(t),caseId=await x.open();await x.consent(caseId);const local=await x.accept(caseId);
  assert.equal((await x.mutate('restarts/services/register',{registration_id:crypto.randomUUID(),case_id:caseId,device_id:x.identity.device_id,service_revision:1,causal_evidence_supported:false})).status,201);
  await x.configure();const support=await x.issue();await x.ack(support);
  const read={schema_version:'sdc.support.restart-registration-read.v1',case_id:caseId,local_receipt_id:local.local_receipt_id};
  await refused(await x.send('restarts/services/read',read),403); // A diagnostic ACK does not authorize restart work.
  const restart=await x.issue('restart');await x.ack(restart);
  const current=await ok(await x.send('restarts/services/read',read));assert.equal(current.registration.service_revision,1);
  const count=()=>x.db.sqlite.prepare("SELECT count FROM admission_usage WHERE tenant_id='self' AND resource=?").get('restart-registration:'+x.identity.device_id).count;
  assert.equal(count(),1);let revoked=false;
  x.db.beforeBatch=async()=>{assert.equal((await x.revoke(restart)).status,200);revoked=true;};
  await refused(await x.send('restarts/services/read',read),409);assert.equal(revoked,true);assert.equal(count(),1);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_restart_inspections').get().n,0);
  assert.equal(x.db.sqlite.prepare('SELECT COUNT(*) n FROM support_restart_operations').get().n,0);
});

// A stale flag cannot remove a previously established authority boundary.
test('PROVISION Broker disabled flag cannot bypass an installed authority and concurrent initialization closes the legacy CAS',async t=>{
  const x=await setup(t),o=await x.ready(),admission=await x.admit(o);
  x.db.beforeBatch=()=>x.configure();
  await refused(await x.send('operations/grant',x.grant(admission)),409);
  assert.equal(x.operation(o).grant_id,null);
  delete x.env.PROVISION_ENABLED;delete x.env.PROVISION_POLICY;
  await refused(await x.send('operations/grant',x.grant(admission)),403);
  assert.equal(x.operation(o).grant_id,null);
});
