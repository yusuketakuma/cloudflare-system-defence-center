import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetRequest } from './support.js';
import { createIngest, CONSENT, CUSTOMER_CONSENT } from '../fleet/ingest.js';
import { uuid, keyFormat, version } from '../fleet/crypto.js';
import { TENANT_PERMISSIONS, adminScopeGuard } from '../fleet/tenancy.js';
import { digest } from '../src/security.js';

const enrollment=JSON.parse(readFileSync(new URL('../contracts/fleet/enrollment.schema.json',import.meta.url),'utf8'));
const tenancy=JSON.parse(readFileSync(new URL('../contracts/fleet/tenancy.schema.json',import.meta.url),'utf8'));
const draft='https://json-schema.org/draft/2020-12/schema';

// This checks only the flat enrollment fixture subset, never production authorization or general JSON Schema.
function flatEnrollmentFixtureMatches(name,value) {
  const shape=enrollment.$defs[name];
  if(!value||typeof value!=='object'||Array.isArray(value)||shape.required.some(key=>!Object.hasOwn(value,key)))return false;
  if(shape.additionalProperties===false&&Object.keys(value).some(key=>!Object.hasOwn(shape.properties,key)))return false;
  return Object.entries(value).every(([key,item])=>{
    let leaf=shape.properties[key];if(!leaf)return false;
    if(leaf.$ref)leaf=enrollment.$defs[leaf.$ref.split('/').at(-1)];
    return (!leaf.type||typeof item===leaf.type)&&(!Object.hasOwn(leaf,'const')||item===leaf.const)&&(!leaf.pattern||new RegExp(leaf.pattern).test(item));
  });
}

test('R3 document contracts freeze exact enrollment and stop shapes without adding APIs or default quota',()=>{
  assert.equal(enrollment.$schema,draft);assert.equal(tenancy.$schema,draft);
  const expected={selfClaim:['claim_id','token','key','connector_version'],customerClaim:['claim_id','token','key','connector_version','credential_storage'],status:['claim_id'],selfConfirm:['claim_id','consent_revision'],customerConfirm:['claim_id','consent_revision']};
  for(const [name,fields]of Object.entries(expected)) {
    assert.equal(enrollment.$defs[name].additionalProperties,false);
    assert.deepEqual([...enrollment.$defs[name].required].sort(),[...fields].sort());
    assert.deepEqual(Object.keys(enrollment.$defs[name].properties).sort(),[...fields].sort());
  }
  assert.equal(enrollment.$defs.customerClaim.properties.credential_storage.const,'keychain');
  assert.equal(enrollment.$defs.selfConfirm.properties.consent_revision.const,CONSENT);
  assert.equal(enrollment.$defs.customerConfirm.properties.consent_revision.const,CUSTOMER_CONSENT);
  assert.deepEqual(tenancy.$defs.permission.enum,[...TENANT_PERMISSIONS]);
  assert.deepEqual(tenancy.$defs.role.enum,['operator_owner','tenant_admin','support_operator','auditor']);
  assert.deepEqual(tenancy.$defs.stop.required,['stop_id','confirm_tenant','reason_code','return_delete_ref','delete_after']);
  assert.equal(tenancy.$defs.stop.additionalProperties,false);
  assert.deepEqual(tenancy.$defs.stop.properties.reason_code.enum,['CONSENT_WITHDRAWN','SERVICE_TERMINATED']);
  assert.equal(tenancy.$defs.globalQuota.properties.singleton.const,1);
  for(const name of ['day_limit','month_limit']) {
    assert.equal(tenancy.$defs.globalQuota.properties[name].minimum,1);
    assert.equal(Object.hasOwn(tenancy.$defs.globalQuota.properties[name],'default'),false);
  }
  assert.equal(tenancy.$defs.customerRealmConfig.properties.CUSTOMER_ENABLED.const,'true');
  assert.deepEqual(tenancy.$defs.quarantineRequest.required,['expected_epoch','new_epoch','approval_id']);
});

test('R3 schema identifier fixtures agree with current runtime key version scope and permission checks',()=>{
  const fixtures={uuid:[crypto.randomUUID(),'11111111-1111-7111-8111-111111111111','not-a-uuid',17],credentialKey:[KEY,KEY.toUpperCase(),'a'.repeat(63),null],connectorVersion:['0.1.0','1.2','1.2.3-alpha.1','1.2.3.4',null,1]};
  for(const [name,values]of Object.entries(fixtures))for(const value of values) {
    const leaf=enrollment.$defs[name],declared=typeof value==='string'&&new RegExp(leaf.pattern).test(value);
    const actual=name==='uuid'?uuid(value):name==='credentialKey'?keyFormat(value):version(value)&&value!==null;
    assert.equal(declared,actual,name);
  }
  const env={CUSTOMER_ENABLED:'true',REALM_EPOCH:'synthetic-realm-1'},identity={issuer:'https://synthetic.cloudflareaccess.com',subject:'synthetic-operator',expiresAt:NOW+3600000};
  for(const tenant of ['tenant-a','self','_invalid','UPPER','a'.repeat(65)]) {
    const declared=new RegExp(tenancy.$defs.identifier.pattern).test(tenant),s={tenant,installation:'installation-a',environment:'synthetic'};
    if(declared)assert.doesNotThrow(()=>adminScopeGuard(env,s,identity));
    else assert.throws(()=>adminScopeGuard(env,s,identity),/SCOPE_DENIED/);
  }
  assert.throws(()=>adminScopeGuard(env,{tenant:'tenant-a',installation:'installation-a',environment:'synthetic'},identity,{permission:'arbitrary.execute'}),/SCOPE_DENIED/);
});

async function enrollmentRoute(t,customer) {
  const db=fleetDatabase();t.after(()=>db.close());db.clock=()=>NOW;
  const env={...fleetEnv(db),...(customer?{CUSTOMER_ENABLED:'true',REALM_EPOCH:'synthetic-realm-1'}:{})};
  const tenant=customer?'tenant-a':'self',installation=customer?'installation-a':'self',consent=customer?CUSTOMER_CONSENT:CONSENT;
  if(customer) {
    db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?,activated_at=? WHERE realm_id=1').run(env.REALM_EPOCH,NOW);
    db.sqlite.exec('INSERT INTO global_request_limits VALUES(1,1000,10000)');
    db.sqlite.prepare('INSERT INTO tenants VALUES(?)').run(tenant);
    db.sqlite.prepare('INSERT INTO installations VALUES(?,?,?,?)').run(tenant,installation,env.ENVIRONMENT,'Synthetic contract');
    db.sqlite.prepare('INSERT INTO request_limits VALUES(?,1000,1000,10000)').run(tenant);
    db.sqlite.prepare(`INSERT INTO tenant_contracts(tenant_id,state,consent_revision,consent_scope,consented_at,consent_expires_at,administrator_ref,maintenance_ref,notification_ref,incident_ref,stop_ref,return_delete_ref,backup_ref,monthly_cost_limit_minor,created_at,updated_at)
      VALUES(?,'active',?,'version-process-status-only',?,?,'synthetic-admin','synthetic-window','synthetic-notify','synthetic-incident','synthetic-stop','synthetic-return','synthetic-backup',0,?,?)`).run(tenant,consent,NOW-1,NOW+86400000,NOW,NOW);
  }
  const token='s'.repeat(43),enrollmentId=crypto.randomUUID(),claimId=crypto.randomUUID();
  db.sqlite.prepare(`INSERT INTO enrollments(tenant_id,enrollment_id,installation_id,environment,alias,token_hash,issued_at,token_expires_at,state,consent_revision,realm_epoch)
    VALUES(?,?,?,?,'Synthetic contract',?,?,?,'issued',?,?)`).run(tenant,enrollmentId,installation,env.ENVIRONMENT,await digest(token),NOW,NOW+900000,consent,customer?env.REALM_EPOCH:null);
  const ingest=createIngest(()=>NOW),send=async(path,body,identity)=>ingest.fetch(await fleetRequest(path,body,identity),env);
  return {db,send,enrollmentId,claimId,consent,body:{claim_id:claimId,token,key:KEY,connector_version:'0.1.0',...(customer?{credential_storage:'keychain'}:{})}};
}

for(const customer of [false,true])test(`R3 ${customer?'customer':'self'} enrollment uses the same positive and negative contract fixtures on real routes`,async t=>{
  const x=await enrollmentRoute(t,customer),claim=customer?'customerClaim':'selfClaim',confirm=customer?'customerConfirm':'selfConfirm';
  const missing={...x.body};delete missing.connector_version;
  const badClaims=[missing,{...x.body,tenant_id:'tenant-b'},{...x.body,key:KEY.toUpperCase()},{...x.body,claim_id:'not-a-uuid'},{...x.body,connector_version:null}];
  if(customer) {
    const withoutStorage={...x.body};delete withoutStorage.credential_storage;
    badClaims.push(withoutStorage,{...x.body,credential_storage:'file'});
  }else badClaims.push({...x.body,credential_storage:'keychain'});
  for(const body of badClaims) {
    assert.equal(flatEnrollmentFixtureMatches(claim,body),false);
    assert.equal((await x.send('/v2/enrollments/claim',body)).status,400);
  }
  assert.equal(flatEnrollmentFixtureMatches(claim,x.body),true);
  const claimed=await x.send('/v2/enrollments/claim',x.body);assert.equal(claimed.status,202);const identity=await claimed.json();
  const status={claim_id:x.claimId};assert.equal(flatEnrollmentFixtureMatches('status',status),true);
  assert.equal((await x.send('/v2/enrollments/status',status,identity)).status,200);
  const extraStatus={...status,consent_revision:x.consent};assert.equal(flatEnrollmentFixtureMatches('status',extraStatus),false);
  assert.equal((await x.send('/v2/enrollments/status',extraStatus,identity)).status,400);
  x.db.sqlite.prepare("UPDATE enrollments SET state='admin_approved' WHERE enrollment_id=?").run(x.enrollmentId);
  for(const body of [{claim_id:x.claimId},{claim_id:x.claimId,consent_revision:customer?CONSENT:CUSTOMER_CONSENT},{claim_id:x.claimId,consent_revision:x.consent,tenant_id:'tenant-b'}]) {
    assert.equal(flatEnrollmentFixtureMatches(confirm,body),false);
    assert.equal((await x.send('/v2/enrollments/confirm',body,identity)).status,400);
  }
  const body={claim_id:x.claimId,consent_revision:x.consent};assert.equal(flatEnrollmentFixtureMatches(confirm,body),true);
  const confirmed=await x.send('/v2/enrollments/confirm',body,identity);assert.equal(confirmed.status,200);
  const result=await confirmed.json();assert.equal(result.state,'active');assert.equal(result.consent_revision,x.consent);assert.equal(result.data_scope,'version-process-status-only');
});
