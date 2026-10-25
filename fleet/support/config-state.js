import { HttpError, exactFields, strictJSON, digest } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { adminScopeGuard, tenantRealmGuard, credentialRealmGuard } from '../tenancy.js';
import { canonical, actorRef } from './contracts.js';
import { CONFIG_PROFILES, CONFIG_PURPOSES } from './config-wire.js';
import { caseGuard } from './cases.js';
import { localConsentGuard } from './consent.js';
import { provisionDeviceGuard } from '../provision.js';
import { all, where, packed, permitted } from '../diagnostics/shared.js';

export { all, where, packed, permitted };
export const NOW='(unixepoch()*1000)';
export const CONFIG_CAPABILITY='sdc.support.config-capabilities.v1';
export const check=(ok,status=403,code='SCOPE_DENIED')=>{if(!ok)throw new HttpError(status,code);};
export const conflict=ok=>check(ok,409,'SUPPORT_CONFIG_CONFLICT');
export const one=(repo,sql,args=[])=>(repo.db.prepare(sql).bind(...args).first());
export const rows=async(repo,sql,args=[])=>(await repo.db.prepare(sql).bind(...args).all()).results;
const integer=v=>Number.isSafeInteger(v)&&v>=0&&!Object.is(v,-0);
const positive=v=>integer(v)&&v>0;
const hash=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const slug=v=>typeof v==='string'&&/^[a-z0-9][a-z0-9_-]{0,63}$/.test(v);
const epoch=v=>typeof v==='string'&&/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/.test(v);
const scopeKeys=['product','tenant','installation','device_id','environment','realm_epoch','policy_epoch','device_epoch','claim_id','key_id','config_profile_id'];
const ownerKeys=['product','config_profile_id','owner_id','owner_revision','owner_evidence_sha256'];
const deviceKeys=['registration_id',...scopeKeys,'owner_id','owner_revision','capability_revision','device_evidence_sha256','not_before','expires_at'];
const same=(a,b,keys)=>keys.every(k=>a[k]===b[k]);
const selected=(v,keys)=>Object.fromEntries(keys.map(k=>[k,v[k]]));

export function configEnabled(env) {
  check(env.SUPPORT_ENABLED==='true'&&env.SUPPORT_CONFIG_ENABLED==='true');
  check(epoch(env.REALM_EPOCH),503,'CONFIG_UNAVAILABLE');
}
export function configRealmGuard(env) {
  check(epoch(env.REALM_EPOCH),503,'CONFIG_UNAVAILABLE');
  return where('EXISTS(SELECT 1 FROM realm_settings WHERE realm_id=1 AND initialized=1 AND quarantine=0 AND realm_epoch=?)',env.REALM_EPOCH);
}
function configPins(env) {
  try {
    check(typeof env.SUPPORT_CONFIG_PINNED_KEYS==='string'&&env.SUPPORT_CONFIG_PINNED_KEYS.length<=16384);
    const keys=strictJSON(env.SUPPORT_CONFIG_PINNED_KEYS),seen=new Set();
    check(Array.isArray(keys)&&keys.length>0&&keys.length<=16);
    for(const key of keys) {
      exactFields(key,['kid','purposes','spki','not_before','expires_at']);
      check(typeof key.kid==='string'&&/^[A-Za-z0-9_-]{1,64}$/.test(key.kid)&&!seen.has(key.kid));seen.add(key.kid);
      check(Array.isArray(key.purposes)&&key.purposes.length>0&&key.purposes.length<=3&&new Set(key.purposes).size===key.purposes.length&&key.purposes.every(p=>CONFIG_PURPOSES.includes(p)));
      check(typeof key.spki==='string'&&/^[A-Za-z0-9_-]+$/.test(key.spki)&&key.spki.length<=2731);
      check(integer(key.not_before)&&integer(key.expires_at)&&key.not_before<key.expires_at);
    }
    check(seen.has(env.SUPPORT_CONFIG_SIGNING_KID));
    return {keys,kid:env.SUPPORT_CONFIG_SIGNING_KID};
  } catch {throw new HttpError(503,'SUPPORT_SIGNING_UNAVAILABLE');}
}
export function configSigning(env) {
  const pins=configPins(env);
  check(typeof env.SUPPORT_CONFIG_PRIVATE_KEY==='string'&&env.SUPPORT_CONFIG_PRIVATE_KEY.length<=8192&&/^[A-Za-z0-9_-]+$/.test(env.SUPPORT_CONFIG_PRIVATE_KEY),503,'SUPPORT_SIGNING_UNAVAILABLE');
  return {...pins,privateKey:env.SUPPORT_CONFIG_PRIVATE_KEY};
}
/** The catalogue is only a candidate; approved owner and device evidence are separate, scoped records. */
export function validateConfigPolicy(value) {
  try {
    if(typeof value==='string'){check(new TextEncoder().encode(value).length<=16384);value=strictJSON(value);}
    const policy=strictJSON(canonical(value));exactFields(policy,['schema_version','policy_revision','registrations','device_registrations']);
    check(policy.schema_version==='sdc.support.config-policy.v1'&&positive(policy.policy_revision));
    check(Array.isArray(policy.registrations)&&policy.registrations.length<=CONFIG_PROFILES.length&&Array.isArray(policy.device_registrations)&&policy.device_registrations.length<=16);
    const profiles=new Set(),ids=new Set(),targets=new Set();
    for(const r of policy.registrations) {
      exactFields(r,ownerKeys);const profile=CONFIG_PROFILES.find(p=>p.config_profile_id===r.config_profile_id);
      check(r.product==='hermes-mcs'&&profile&&r.owner_id===profile.owner_id&&positive(r.owner_revision)&&hash(r.owner_evidence_sha256)&&!profiles.has(r.config_profile_id));profiles.add(r.config_profile_id);
    }
    for(const r of policy.device_registrations) {
      exactFields(r,deviceKeys);
      check(uuid(r.registration_id)&&!ids.has(r.registration_id));ids.add(r.registration_id);
      check(slug(r.tenant)&&slug(r.installation)&&uuid(r.device_id)&&typeof r.environment==='string'&&/^[a-z0-9_-]{1,32}$/.test(r.environment)&&epoch(r.realm_epoch));
      check(uuid(r.claim_id)&&uuid(r.key_id)&&positive(r.policy_epoch)&&positive(r.device_epoch)&&r.capability_revision===CONFIG_CAPABILITY&&hash(r.device_evidence_sha256));
      check(integer(r.not_before)&&integer(r.expires_at)&&r.not_before<r.expires_at);
      check(policy.registrations.some(o=>same(o,r,['product','config_profile_id','owner_id','owner_revision'])));
      const target=canonical(selected(r,['product','tenant','installation','device_id','environment','config_profile_id']));check(!targets.has(target));targets.add(target);
    }
    return policy;
  } catch {throw new HttpError(503,'SUPPORT_CONFIG_POLICY_UNAVAILABLE');}
}
export async function configPolicy(env) {
  configEnabled(env);
  const policy=validateConfigPolicy(env.SUPPORT_CONFIG_POLICY),signing=configPins(env);
  check(typeof env.AUDIENCE==='string'&&typeof env.SUPPORT_HOST==='string'&&typeof env.CONSOLE_HOST==='string',503,'SUPPORT_CONFIG_POLICY_UNAVAILABLE');
  // Commit both bounded documents by digest so two legal 16KiB inputs never overflow the CJSON encoder together.
  const policy_sha256=await digest(canonical(policy)),pins_sha256=await digest(canonical(signing.keys));
  return {...policy,hash:await digest(canonical({schema_version:'sdc.support.config-authority-binding.v1',policy_sha256,pins_sha256,kid:signing.kid,audience:env.AUDIENCE,host:env.SUPPORT_HOST,console_host:env.CONSOLE_HOST,realm_epoch:env.REALM_EPOCH}))};
}
export const configPolicyGuard=(env,p)=>where('EXISTS(SELECT 1 FROM support_config_authority WHERE singleton=1 AND realm_epoch=? AND policy_revision=? AND policy_hash=?)',env.REALM_EPOCH,p.policy_revision,p.hash);
export const noConfigIntegrityHold=(s,device)=>where('NOT EXISTS(SELECT 1 FROM support_config_integrity_holds WHERE tenant_id=? AND device_id=?)',s.tenant,device);
export function configRegistration(p,b,now) {
  check(integer(now));
  const matches=p.device_registrations.filter(r=>same(r,b,scopeKeys)&&r.not_before<=now&&now<r.expires_at);
  check(matches.length===1);return matches[0];
}
export async function configureConfigAuthority(env,repo,{approval_id,expected_policy_revision,expected_policy_hash}) {
  const p=await configPolicy(env);check(uuid(approval_id)&&integer(expected_policy_revision),400,'SUPPORT_INVALID_CONFIG_CONTRACT');
  check(expected_policy_revision===0?expected_policy_hash===null:hash(expected_policy_hash),400,'SUPPORT_INVALID_CONFIG_CONTRACT');
  const payloadHash=await digest(canonical({approval_id,expected_policy_revision,expected_policy_hash,realm_epoch:env.REALM_EPOCH,policy_revision:p.policy_revision,policy_hash:p.hash}));
  const prior=await one(repo,'SELECT payload_hash FROM support_config_authority_receipts WHERE approval_id=?',[approval_id]);
  if(prior){conflict(prior.payload_hash===payloadHash&&await permitted(repo,all(configRealmGuard(env),configPolicyGuard(env,p))));return {policy_revision:p.policy_revision,policy_hash:p.hash};}
  conflict(p.policy_revision>expected_policy_revision);
  const initial=expected_policy_revision===0;
  const g=all(configRealmGuard(env),initial?where('NOT EXISTS(SELECT 1 FROM support_config_authority)'):where('EXISTS(SELECT 1 FROM support_config_authority WHERE singleton=1 AND policy_revision=? AND policy_hash=?)',expected_policy_revision,expected_policy_hash),
    where('NOT EXISTS(SELECT 1 FROM support_config_authority_receipts WHERE approval_id=? OR realm_epoch=? AND policy_revision=?)',approval_id,env.REALM_EPOCH,p.policy_revision));
  await configCommit(repo,{tenant:'self'},'authority',g,[
    ['INSERT INTO support_config_authority_receipts SELECT ?,?,?,?,?,$TIME WHERE $COMMIT',[approval_id,payloadHash,env.REALM_EPOCH,p.policy_revision,p.hash]],
    [initial?'INSERT INTO support_config_authority SELECT 1,?,?,?,$TIME WHERE $COMMIT':'UPDATE support_config_authority SET realm_epoch=?,policy_revision=?,policy_hash=?,updated_at=$TIME WHERE singleton=1 AND $COMMIT',[env.REALM_EPOCH,p.policy_revision,p.hash]],
  ],{resource:approval_id});
  return {policy_revision:p.policy_revision,policy_hash:p.hash};
}
export function configAdminGuard(env,s,admin,{device,read=false,approver=false}={}) {
  check(admin&&typeof admin.issuer==='string'&&typeof admin.subject==='string');
  if(!read){configEnabled(env);check(Number.isSafeInteger(admin.csrfExpiresAt),403,'CSRF_DENIED');}
  const grant=adminScopeGuard(env,s,admin,{device,permission:read?'support.read':'support.operate'});
  return s.tenant==='self'||approver?all(grant,where('EXISTS(SELECT 1 FROM admin_memberships WHERE tenant_id=? AND issuer=? AND subject=? AND active=1 AND role=?)',s.tenant,admin.issuer,admin.subject,s.tenant==='self'?'operator_owner':'tenant_admin')):grant;
}
export function configDeviceAuth(env,s,auth,{metadata=false}={}) {
  auth.allowed="d.state='active' AND c.status='active' AND d.installation_id=? AND d.environment=?";
  auth.allowedArgs=[s.installation,s.environment];
  auth.realmGuard=metadata?all(tenantRealmGuard(env,s,{lifecycle:true}),where('c.realm_epoch=?',env.REALM_EPOCH)):credentialRealmGuard(env,s);
}
/** Dedicated metadata identity resolution only; the caller must authenticate HMAC and bind a known receipt before returning data. */
export async function resolveConfigMetadataScope(db,credential,env) {
  check(credential&&uuid(credential.device_id)&&uuid(credential.key_id));
  const found=(await db.prepare("SELECT d.tenant_id,d.installation_id,d.environment,d.device_id,c.realm_epoch FROM devices d JOIN device_credentials c ON c.tenant_id=d.tenant_id AND c.device_id=d.device_id WHERE d.device_id=? AND c.key_id=? AND d.state='active' AND c.status='active' AND (c.expires_at IS NULL OR c.expires_at>"+NOW+") AND (SELECT COUNT(DISTINCT tenant_id) FROM devices WHERE device_id=?)=1").bind(credential.device_id,credential.key_id,credential.device_id).all()).results;
  check(found.length===1&&found[0].realm_epoch===env.REALM_EPOCH);
  const r=found[0],s={tenant:r.tenant_id,installation:r.installation_id,environment:r.environment,device:r.device_id};
  const g=all(configRealmGuard(env),tenantRealmGuard(env,s,{lifecycle:true}));check(await permitted({db},g));return s;
}
export async function configCurrentGuard(env,s,repo,row,p,{approval=true,accepted=false,auth=null,now=Date.now()}={}) {
  const b=strictJSON(row.intent),registration=configRegistration(p,b,now);
  check(row.config_authority_revision===p.policy_revision&&row.config_authority_hash===p.hash&&row.device_registration_id===registration.registration_id);
  const bound={device:b.device_id,key:b.key_id,epoch:b.device_epoch};
  if(auth)check(auth.device===bound.device&&auth.key===bound.key&&auth.epoch===bound.epoch);
  const args={caseId:b.case_id,deviceId:b.device_id,caseEpoch:b.case_epoch,consentEpoch:b.local_consent_epoch};
  const g=[configRealmGuard(env),tenantRealmGuard(env,s),configPolicyGuard(env,p),noConfigIntegrityHold(s,b.device_id),
    caseGuard(env,s,{...args,actor:{issuer:row.requester_issuer,subject:row.requester_subject}}),
    localConsentGuard(s,bound,{...args,requestedBy:row.requested_by}),
    where('?<='+NOW+' AND ?>'+NOW,registration.not_before,registration.expires_at),
    where("EXISTS(SELECT 1 FROM devices d JOIN device_credentials k ON k.tenant_id=d.tenant_id AND k.device_id=d.device_id JOIN enrollments e ON e.tenant_id=k.tenant_id AND e.device_id=k.device_id AND e.key_id=k.key_id WHERE d.tenant_id=? AND d.device_id=? AND d.installation_id=? AND d.environment=? AND d.state='active' AND d.policy_epoch=? AND k.key_id=? AND k.status='active' AND k.realm_epoch=? AND (k.expires_at IS NULL OR k.expires_at>"+NOW+") AND e.claim_id=? AND e.state='active' AND e.realm_epoch=k.realm_epoch)",s.tenant,b.device_id,s.installation,s.environment,b.device_epoch,b.key_id,b.realm_epoch,b.claim_id),
    where('?>'+NOW,row.expires_at)];
  if(approval)g.push(caseGuard(env,s,{...args,actor:{issuer:row.approver_issuer,subject:row.approver_subject},permission:'case.approve'}));
  if(accepted)g.push(where('EXISTS(SELECT 1 FROM support_config_acceptances WHERE tenant_id=? AND operation_id=? AND accept_id=? AND local_change_receipt_id=? AND local_change_receipt_hash=? AND key_id=? AND claim_id=? AND expires_at>'+NOW+') AND ?>'+NOW,s.tenant,row.operation_id,row.accept_id,row.local_change_receipt_id,row.local_change_receipt_hash,b.key_id,b.claim_id,strictJSON(row.payload).expires_at));
  g.push(await provisionDeviceGuard(env,s,repo,bound,'support'));return all(...g);
}
/** Historical key metadata survives secret retirement; no old expiry or old case grant becomes current execution authority. */
export async function configMetadataGuard(env,s,repo,row,auth) {
  const b=strictJSON(row.intent);
  check(row.device_id===auth.device&&b.tenant===s.tenant&&b.installation===s.installation&&b.environment===s.environment&&b.realm_epoch===env.REALM_EPOCH);
  const chain=[],seen=new Set();let key=auth.key,last=Number.MAX_SAFE_INTEGER+1,reached=false;
  for(let n=0;n<64;n++) {
    check(uuid(key)&&!seen.has(key));seen.add(key);
    const c=await one(repo,'SELECT key_id,previous_key_id,generation,realm_epoch FROM device_credentials WHERE tenant_id=? AND device_id=? AND key_id=?',[s.tenant,auth.device,key]);
    check(c&&c.realm_epoch===env.REALM_EPOCH&&positive(c.generation)&&c.generation<last);last=c.generation;
    chain.push([c.key_id,c.previous_key_id,c.generation]);
    if(c.key_id===b.key_id){reached=true;break;}key=c.previous_key_id;
  }
  check(reached);
  // One bounded list avoids repeating tenant/device/realm across 64 snapshots in the packed guard.
  const snapshot=where('NOT EXISTS(SELECT 1 FROM json_each(?) expected WHERE NOT EXISTS(SELECT 1 FROM device_credentials k WHERE k.tenant_id=? AND k.device_id=? AND k.realm_epoch=? AND k.key_id=json_extract(expected.value,\'$[0]\') AND k.previous_key_id IS json_extract(expected.value,\'$[1]\') AND k.generation=json_extract(expected.value,\'$[2]\')))',canonical(chain),s.tenant,auth.device,env.REALM_EPOCH);
  return all(configRealmGuard(env),tenantRealmGuard(env,s,{lifecycle:true}),snapshot,
    where("EXISTS(SELECT 1 FROM enrollments WHERE tenant_id=? AND device_id=? AND installation_id=? AND environment=? AND claim_id=? AND key_id=? AND realm_epoch=? AND state='active')",s.tenant,auth.device,s.installation,s.environment,b.claim_id,b.key_id,env.REALM_EPOCH),
    where("EXISTS(SELECT 1 FROM support_config_operations o JOIN support_config_admissions n ON n.tenant_id=o.tenant_id AND n.operation_id=o.operation_id WHERE o.tenant_id=? AND o.operation_id=? AND o.device_id=? AND o.payload_hash=? AND o.receipt_id=? AND o.admission_id=? AND o.grant_id IS ? AND o.realm_epoch=? AND n.admission_id=o.admission_id AND n.receipt_id=o.receipt_id AND n.payload_hash=o.payload_hash AND n.key_id=o.key_id AND n.claim_id=o.claim_id AND (o.grant_id IS NOT NULL OR o.state IN ('locally_admitted','canceled','expired') AND o.state_revision=0))",s.tenant,row.operation_id,auth.device,row.payload_hash,row.receipt_id,row.admission_id,row.grant_id,env.REALM_EPOCH));
}
export async function configCommit(repo,s,code,g,writes,{auth,admin,authorization,resource,requestId=crypto.randomUUID()}={}) {
  const guard=packed(g);
  if(admin){check(authorization);admin={...admin,subject:await actorRef(admin),guard:packed(authorization)};}
  await repo.commit(s.tenant,requestId,repo.now(),code,guard.sql,guard.args,writes,{auth,admin,globalOnly:true,audit:{action:'SUPPORT_CONFIG_'+code.toUpperCase(),resource:resource??s.tenant}});
  return repo.acceptedAt;
}
