import { HttpError, digest } from '../src/security.js';
import { uuid } from './crypto.js';
import { tenantRealmGuard, adminScopeGuard } from './tenancy.js';
import { canonical, provisionPolicy, provisionHash, validateProvisionControl, PROVISION_CHANNEL, PROVISION_VALIDATOR, PROVISION_MAX } from './provision-contracts.js';

const deny=(ok,status=403,code='SCOPE_DENIED')=>{if(!ok)throw new HttpError(status,code);};
const where=(sql,...args)=>({sql,args});
const and=(...parts)=>({sql:parts.map(p=>`(${p.sql})`).join(' AND '),args:parts.flatMap(p=>p.args)});
const stamp=async repo=>(await repo.db.prepare('SELECT unixepoch()*1000 AS now').first()).now;
const scoped=(row,s,root)=>row&&row.installation_id===s.installation&&row.environment===s.environment&&row.root_id===root;
const rowScope=(s,root,profile)=>[s.tenant,s.installation,s.environment,root,profile];
const headGuard=(s,root,profile,head)=>head?where('EXISTS(SELECT 1 FROM provision_heads WHERE tenant_id=? AND installation_id=? AND environment=? AND root_id=? AND profile_id=? AND provision_id=? AND generation=? AND state=?)',...rowScope(s,root,profile),head.provision_id,head.generation,head.state):where('NOT EXISTS(SELECT 1 FROM provision_heads WHERE tenant_id=? AND installation_id=? AND environment=? AND root_id=? AND profile_id=?)',...rowScope(s,root,profile));
const readHead=(repo,s,root,profile)=>repo.one(s.tenant,'SELECT * FROM provision_heads WHERE tenant_id=? AND installation_id=? AND environment=? AND root_id=? AND profile_id=?',[s.installation,s.environment,root,profile]);
const authorityGuard=(ctx)=>where('EXISTS(SELECT 1 FROM provision_authority WHERE singleton=1 AND realm_epoch=? AND console_origin=? AND policy_revision=? AND policy_hash=?)',ctx.epoch,ctx.consoleOrigin,ctx.policy.value.policy_revision,ctx.policy.hash);
async function context(env,s,repo) {
  const policy=await provisionPolicy(env),realm=tenantRealmGuard(env,s);deny(!realm.legacySelf);
  const ctx={epoch:env.REALM_EPOCH,consoleOrigin:'https://'+env.CONSOLE_HOST,policy,realm};
  deny(await repo.db.prepare('SELECT 1 AS allowed WHERE '+and(realm,authorityGuard(ctx)).sql).bind(...and(realm,authorityGuard(ctx)).args).first());
  return ctx;
}
function adminGuard(env,s,admin,device=null,write=true) {
  if(write)deny(Number.isSafeInteger(admin.csrfExpiresAt),403,'CSRF_DENIED');
  const guard=adminScopeGuard(env,s,admin,{permission:'fleet.manage',device});
  admin.guard=and(guard,where('EXISTS(SELECT 1 FROM admin_memberships WHERE tenant_id=? AND issuer=? AND subject=? AND active=1 AND role=?)',s.tenant,admin.issuer,admin.subject,s.tenant==='self'?'operator_owner':'tenant_admin'));
  return admin.guard;
}
const quotaResource=(kind,s,root,profile)=>kind==='issue'?`provision-issue:${s.installation}`:`provision-${kind}:${s.installation}:${root}:${profile}`;
function quota(kind,s,root,profile) {
  const resource=quotaResource(kind,s,root,profile),limit=kind==='read'?60:10;
  return {guard:where("COALESCE((SELECT count FROM admission_usage WHERE tenant_id=? AND resource=? AND bucket=date($NOW/1000,'unixepoch')),0)<?",s.tenant,resource,limit),write:["INSERT INTO admission_usage(tenant_id,resource,bucket,count) SELECT ?,?,date($TIME/1000,'unixepoch'),1 WHERE $COMMIT ON CONFLICT(tenant_id,resource,bucket) DO UPDATE SET count=count+1",[s.tenant,resource]]};
}
async function commit(ctx,s,repo,id,time,guard,writes,{admin,auth,action,resource,kind,root,profile,replay=false}) {
  const budget=replay?null:quota(kind,s,root,profile);
  // Allocation may precede the batch by a round trip; every live expiry has its own commit guard.
  const all=and(ctx.realm,authorityGuard(ctx),where('$NOW>=? AND $NOW<=?',time,time+5000),guard,...(budget?[budget.guard]:[]));
  await repo.commit(s.tenant,id,time,'saved',all.sql,all.args,[...writes,...(budget?[budget.write]:[])],{admin,auth,globalOnly:true,audit:{action,resource}});
}

/** Trusted deployment/recovery helper only; never exposed as an HTTP operation. */
export async function configureProvisionAuthority(env,repo,{expected_policy_hash,expected_policy_revision,approval_id}) {
  deny(uuid(approval_id),400,'INVALID_PROVISION');
  deny(expected_policy_hash===null?expected_policy_revision===null:provisionHash(expected_policy_hash)&&uuid(expected_policy_revision),400,'INVALID_PROVISION');
  const s={tenant:'self',installation:'self',environment:env.ENVIRONMENT},policy=await provisionPolicy(env),realm=tenantRealmGuard(env,s);deny(!realm.legacySelf);
  deny(await repo.db.prepare('SELECT 1 AS current WHERE '+realm.sql).bind(...realm.args).first());
  const origin='https://'+env.CONSOLE_HOST;
  const payloadHash=await digest(canonical({expected_policy_hash,expected_policy_revision,approval_id,realm_epoch:env.REALM_EPOCH,console_origin:origin,policy_hash:policy.hash,policy_revision:policy.value.policy_revision}));
  const old=await repo.db.prepare('SELECT * FROM provision_authority_receipts WHERE approval_id=?').bind(approval_id).first();
  if(old) {
    deny(old.payload_hash===payloadHash,409,'PROVISION_CONFLICT');
    deny(await repo.db.prepare('SELECT 1 AS current FROM provision_authority WHERE singleton=1 AND realm_epoch=? AND console_origin=? AND policy_revision=? AND policy_hash=?').bind(env.REALM_EPOCH,origin,policy.value.policy_revision,policy.hash).first(),409,'PROVISION_CONFLICT');
    return {code:'configured',policy_hash:policy.hash,policy_revision:policy.value.policy_revision};
  }
  const prior=await repo.db.prepare('SELECT * FROM provision_authority WHERE singleton=1').first();
  deny(prior?prior.policy_hash===expected_policy_hash&&prior.policy_revision===expected_policy_revision:expected_policy_hash===null&&expected_policy_revision===null,409,'PROVISION_CONFLICT');
  if(prior)deny(prior.policy_hash!==policy.hash||prior.realm_epoch!==env.REALM_EPOCH,409,'PROVISION_CONFLICT');
  deny(!await repo.db.prepare('SELECT approval_id FROM provision_authority_receipts WHERE realm_epoch=? AND policy_revision=?').bind(env.REALM_EPOCH,policy.value.policy_revision).first(),409,'PROVISION_CONFLICT');
  const guard=and(realm,prior?where('EXISTS(SELECT 1 FROM provision_authority WHERE singleton=1 AND policy_hash=? AND policy_revision=? AND realm_epoch=? AND console_origin=?)',prior.policy_hash,prior.policy_revision,prior.realm_epoch,prior.console_origin):where('NOT EXISTS(SELECT 1 FROM provision_authority WHERE singleton=1)'),where("NOT EXISTS(SELECT 1 FROM provision_heads WHERE state='active' AND generation>=?)",PROVISION_MAX),where('NOT EXISTS(SELECT 1 FROM provision_authority_receipts WHERE realm_epoch=? AND policy_revision=?)',env.REALM_EPOCH,policy.value.policy_revision));
  await repo.commit('self',crypto.randomUUID(),repo.now(),'configured',guard.sql,guard.args,[
    ['INSERT INTO provision_authority(singleton,realm_epoch,console_origin,policy_revision,policy_hash,updated_at) SELECT 1,?,?,?,?,$TIME WHERE $COMMIT ON CONFLICT(singleton) DO UPDATE SET realm_epoch=excluded.realm_epoch,console_origin=excluded.console_origin,policy_revision=excluded.policy_revision,policy_hash=excluded.policy_hash,updated_at=excluded.updated_at',[env.REALM_EPOCH,origin,policy.value.policy_revision,policy.hash]],
    ["UPDATE provision_heads SET state='revoked',generation=generation+1,updated_at=$TIME WHERE state='active' AND $COMMIT"],
    ['INSERT INTO provision_authority_receipts SELECT ?,?,?,?,?,$TIME WHERE $COMMIT',[approval_id,payloadHash,env.REALM_EPOCH,policy.value.policy_revision,policy.hash]],
  ],{audit:{action:'PROVISION_AUTHORITY_CONFIGURED',resource:approval_id}});
  return {code:'configured',policy_hash:policy.hash,policy_revision:policy.value.policy_revision};
}

async function issuance(repo,s,body) {
  const row=await repo.one(s.tenant,'SELECT * FROM provision_issuances WHERE tenant_id=? AND provision_id=?',[body.provision_id]);
  deny(scoped(row,s,body.root_id));
  return row;
}
async function currentAdmin(env,s,repo,admin,device=null) {
  const guard=adminGuard(env,s,admin,device);
  deny(await repo.db.prepare('SELECT 1 AS allowed WHERE '+guard.sql).bind(...guard.args).first());
}
function stateOf(row,head,ctx,time) {
  if(row.realm_epoch!==ctx.epoch||row.policy_hash!==ctx.policy.hash||head?.state==='revoked')return 'revoked';
  if(!head||head.provision_id!==row.provision_id||head.generation!==row.generation)return 'superseded';
  return row.expires_at<=time?'expired':'current';
}
async function statusValue(row,head,ctx,s,repo,time,local=null) {
  const ack=local?await repo.one(s.tenant,'SELECT result FROM provision_acks WHERE tenant_id=? AND provision_id=? AND local_receipt_id=?',[row.provision_id,local]):null;
  return {provision_id:row.provision_id,root_id:row.root_id,bundle_hash:row.bundle_hash,generation:row.generation,current_generation:head?.generation??row.generation,current_provision_id:head?.provision_id??row.provision_id,state:stateOf(row,head,ctx,time),realm_epoch:ctx.epoch,policy_revision:ctx.policy.value.policy_revision,expires_at:row.expires_at,receipt:ack?JSON.parse(ack.result):null};
}
async function enrollmentBinding(repo,s,id) {
  const row=await repo.enrollment(s.tenant,id);deny(row&&row.installation_id===s.installation&&row.environment===s.environment);return row;
}
function enrollmentGuard(s,row) {
  return where('EXISTS(SELECT 1 FROM enrollments WHERE tenant_id=? AND enrollment_id=? AND installation_id=? AND environment=? AND state=? AND device_id IS ? AND claim_id IS ? AND realm_epoch IS ?)',s.tenant,row.enrollment_id,s.installation,s.environment,row.state,row.device_id,row.claim_id,row.realm_epoch);
}
async function issue(body,env,s,repo,admin,id,ctx,hash) {
  await currentAdmin(env,s,repo,admin,body.device_id);
  const prior=await repo.one(s.tenant,'SELECT * FROM provision_issuances WHERE tenant_id=? AND provision_id=?',[body.issue_id]);
  if(prior) {
    deny(scoped(prior,s,body.root_id));deny(prior.request_hash===hash,409,'PROVISION_CONFLICT');
    const head=await readHead(repo,s,prior.root_id,prior.profile_id),time=await stamp(repo);
    deny(stateOf(prior,head,ctx,time)==='current'&&prior.import_expires_at>time,409,'PROVISION_CONFLICT');
    await commit(ctx,s,repo,id,time,and(headGuard(s,prior.root_id,prior.profile_id,head),where('?>$NOW AND ?>$NOW',prior.import_expires_at,prior.expires_at)),[],{admin,action:'PROVISION_EXPORTED',resource:prior.provision_id,kind:'issue',root:prior.root_id,profile:prior.profile_id,replay:true});
    return {status:200,data:{schema_version:'sdc.provision.issue-response.v1',bundle:JSON.parse(prior.bundle),bundle_hash:prior.bundle_hash}};
  }
  const profile=ctx.policy.value.profiles.find(p=>p.profile_id===body.profile_id);deny(profile,503,'PROVISION_CONFIG_UNAVAILABLE');
  const enrollment=await enrollmentBinding(repo,s,body.enrollment_id),head=await readHead(repo,s,body.root_id,body.profile_id),time=await stamp(repo);
  deny(enrollment.realm_epoch===ctx.epoch);let device=null,monitorDevice=null;
  if(body.profile_id==='monitor') {
    const previous=head?await repo.one(s.tenant,'SELECT enrollment_id FROM provision_issuances WHERE tenant_id=? AND provision_id=?',[head.provision_id]):null;
    deny(!head||previous?.enrollment_id===enrollment.enrollment_id);
    if(head&&enrollment.state==='active') {
      monitorDevice=await repo.device(s.tenant,enrollment.device_id);
      deny(previous?.enrollment_id===enrollment.enrollment_id&&monitorDevice?.state==='active'&&monitorDevice.installation_id===s.installation&&monitorDevice.environment===s.environment);
    }else deny(enrollment.state==='issued'&&enrollment.device_id===null&&enrollment.claim_id===null&&enrollment.token_expires_at>time);
  }
  else {
    device=await repo.device(s.tenant,body.device_id);
    deny(device&&device.installation_id===s.installation&&device.environment===s.environment&&device.state==='active'&&enrollment.state==='active'&&enrollment.device_id===device.device_id&&uuid(enrollment.claim_id));
  }
  deny((head?.generation??0)===body.expected_generation&&(head?.provision_id??null)===body.expected_provision_id,409,'PROVISION_CONFLICT');
  deny(!head||head.device_id===body.device_id,409,'PROVISION_CONFLICT');
  deny(!device||!await repo.one(s.tenant,"SELECT provision_id FROM provision_heads WHERE tenant_id=? AND device_id=? AND profile_id=? AND state='active' AND root_id!=?",[device.device_id,body.profile_id,body.root_id]),409,'PROVISION_CONFLICT');
  deny(profile.pins.every(k=>k.not_before<=time&&time<k.expires_at),503,'PROVISION_CONFIG_UNAVAILABLE');
  const expires=Math.min(time+30*86400000,...profile.pins.map(k=>k.expires_at)),importExpires=Math.min(time+1800000,expires,...(device||monitorDevice?[]:[enrollment.token_expires_at]));
  deny(importExpires>time,409,'PROVISION_CONFLICT');
  const bundle={schema_version:'sdc.provision.bundle.v1',provision_id:body.issue_id,root_id:body.root_id,enrollment_id:body.enrollment_id,policy_revision:ctx.policy.value.policy_revision,previous_provision_id:head?.provision_id??null,tenant:s.tenant,installation:s.installation,environment:s.environment,realm_epoch:ctx.epoch,profile_id:body.profile_id,generation:body.expected_generation+1,device_id:device?.device_id??null,claim_id:device?enrollment.claim_id:null,device_epoch:device?.policy_epoch??null,origin:profile.origin,audience:profile.audience,pins:profile.pins,console_origin:'https://'+env.CONSOLE_HOST,issuer_ref:ctx.policy.value.issuer_ref,channel_ref:PROVISION_CHANNEL,issued_by:await digest(canonical([admin.issuer,admin.subject])),validator_revision:PROVISION_VALIDATOR,policy_hash:ctx.policy.hash,issued_at:time,import_expires_at:importExpires,expires_at:expires};
  const bytes=canonical(bundle),bundleHash=await digest(bytes);deny(new TextEncoder().encode(bytes).length<=16384,503,'PROVISION_CONFIG_UNAVAILABLE');
  const boundDevice=device??monitorDevice;
  const deviceGuard=boundDevice?where("EXISTS(SELECT 1 FROM devices WHERE tenant_id=? AND device_id=? AND installation_id=? AND environment=? AND state='active' AND policy_epoch=?)",s.tenant,boundDevice.device_id,s.installation,s.environment,boundDevice.policy_epoch):where('?>$NOW',enrollment.token_expires_at);
  const guard=and(headGuard(s,body.root_id,body.profile_id,head),enrollmentGuard(s,enrollment),deviceGuard,where('?>$NOW AND ?>$NOW',importExpires,expires),where('NOT EXISTS(SELECT 1 FROM provision_issuances WHERE tenant_id=? AND provision_id=?)',s.tenant,body.issue_id),...(!device?[]:[where("NOT EXISTS(SELECT 1 FROM provision_heads WHERE tenant_id=? AND device_id=? AND profile_id=? AND state='active' AND root_id!=?)",s.tenant,device.device_id,body.profile_id,body.root_id)]));
  const writes=[
    ['INSERT INTO provision_issuances SELECT '+Array(21).fill('?').join(',')+' WHERE $COMMIT',[s.tenant,body.issue_id,s.installation,s.environment,body.root_id,body.profile_id,bundle.generation,bundle.previous_provision_id,body.enrollment_id,bundle.device_id,bundle.device_epoch,bundle.claim_id,ctx.epoch,bundle.policy_revision,ctx.policy.hash,hash,bundleHash,bytes,time,importExpires,expires]],
    ["INSERT INTO provision_heads SELECT ?,?,?,?,?,?,?,?,'active',$TIME WHERE $COMMIT ON CONFLICT(tenant_id,installation_id,environment,root_id,profile_id) DO UPDATE SET provision_id=excluded.provision_id,generation=excluded.generation,state='active',updated_at=excluded.updated_at",[...rowScope(s,body.root_id,body.profile_id),body.device_id,body.issue_id,bundle.generation]],
  ];
  try {await commit(ctx,s,repo,id,time,guard,writes,{admin,action:'PROVISION_ISSUED',resource:body.issue_id,kind:'issue',root:body.root_id,profile:body.profile_id});}
  catch(error) {
    if(error instanceof HttpError&&error.status===409&&await repo.one(s.tenant,'SELECT provision_id FROM provision_issuances WHERE tenant_id=? AND provision_id=?',[body.issue_id]))return issue(body,env,s,repo,admin,id,ctx,hash);
    throw error;
  }
  return {status:201,data:{schema_version:'sdc.provision.issue-response.v1',bundle:JSON.parse(bytes),bundle_hash:bundleHash}};
}

export async function readProvisionConsole(env,s,repo,admin,id) {
  const ctx=await context(env,s,repo);adminGuard(env,s,admin,null,false);
  const time=await stamp(repo);
  const enrollments=await repo.rows(s.tenant,"SELECT enrollment_id,device_id,state FROM enrollments WHERE tenant_id=? AND installation_id=? AND environment=? AND realm_epoch=? AND (state='active' OR state='issued' AND token_expires_at>?) ORDER BY issued_at DESC LIMIT 100",[s.installation,s.environment,ctx.epoch,time]);
  const heads=await repo.rows(s.tenant,`SELECT h.root_id,h.profile_id,h.provision_id,h.generation,h.state,i.enrollment_id,i.device_id,i.bundle_hash,i.expires_at
    FROM provision_heads h JOIN provision_issuances i ON i.tenant_id=h.tenant_id AND i.provision_id=h.provision_id
    WHERE h.tenant_id=? AND h.installation_id=? AND h.environment=? ORDER BY h.updated_at DESC LIMIT 100`,[s.installation,s.environment]);
  await commit(ctx,s,repo,id,time,where('1=1'),[],{admin,action:'PROVISION_CONSOLE_VIEWED',resource:s.installation,kind:'read',root:'console',profile:'all'});
  return {issuer_ref:ctx.policy.value.issuer_ref,profiles:ctx.policy.value.profiles.map(p=>({profile_id:p.profile_id,origin:p.origin})),enrollments,heads};
}

export async function provisionAdminMutation(path,body,env,s,repo,admin,id,now,{requestHash}={}) {
  const kind=path.slice('/admin/v1/provisioning/'.length);deny(path.startsWith('/admin/v1/provisioning/')&&['issue','read','revoke'].includes(kind),400,'UNKNOWN_ROUTE');
  validateProvisionControl(kind,body);const ctx=await context(env,s,repo),hash=requestHash??await digest(canonical(body));
  if(kind==='issue')return issue(body,env,s,repo,admin,id,ctx,hash);
  const row=await issuance(repo,s,body);await currentAdmin(env,s,repo,admin,row.device_id);
  if(Object.hasOwn(body,'bundle_hash'))deny(row.bundle_hash===body.bundle_hash,409,'PROVISION_CONFLICT');
  const head=await readHead(repo,s,row.root_id,row.profile_id),time=await stamp(repo);
  if(kind==='read') {
    await commit(ctx,s,repo,id,time,headGuard(s,row.root_id,row.profile_id,head),[],{admin,action:'PROVISION_VIEWED',resource:row.provision_id,kind:'read',root:row.root_id,profile:row.profile_id});
    const status=await statusValue(row,head,ctx,s,repo,repo.acceptedAt);
    return {status:200,data:{schema_version:'sdc.provision.read-response.v1',status,bundle:status.state==='current'?JSON.parse(row.bundle):null}};
  }
  const previous=await repo.one(s.tenant,'SELECT * FROM provision_revocations WHERE tenant_id=? AND revoke_id=?',[body.revoke_id]);
  if(previous) {
    deny(previous.provision_id===row.provision_id&&previous.root_id===row.root_id);deny(previous.request_hash===hash,409,'PROVISION_CONFLICT');
    await commit(ctx,s,repo,id,time,headGuard(s,row.root_id,row.profile_id,head),[],{admin,action:'PROVISION_REVOKE_REPLAYED',resource:row.provision_id,kind:'revoke',root:row.root_id,profile:row.profile_id,replay:true});
    return {status:200,data:JSON.parse(previous.result)};
  }
  deny(head&&head.provision_id===row.provision_id&&head.generation===body.expected_generation&&head.state==='active'&&head.generation<PROVISION_MAX,409,'PROVISION_CONFLICT');
  const result={schema_version:'sdc.provision.revoke-response.v1',revoke_id:body.revoke_id,provision_id:row.provision_id,root_id:row.root_id,bundle_hash:row.bundle_hash,generation:head.generation+1,revoked_at:time};
  try {await commit(ctx,s,repo,id,time,headGuard(s,row.root_id,row.profile_id,head),[
    ["UPDATE provision_heads SET state='revoked',generation=generation+1,updated_at=$TIME WHERE tenant_id=? AND installation_id=? AND environment=? AND root_id=? AND profile_id=? AND $COMMIT",rowScope(s,row.root_id,row.profile_id)],
    ["INSERT INTO provision_revocations SELECT ?,?,?,?,?,?,?,json_set(?,'$.revoked_at',$TIME),$TIME WHERE $COMMIT",[s.tenant,body.revoke_id,row.provision_id,row.root_id,row.bundle_hash,result.generation,hash,JSON.stringify(result)]],
  ],{admin,action:'PROVISION_REVOKED',resource:row.provision_id,kind:'revoke',root:row.root_id,profile:row.profile_id});}
  catch(error) {
    if(error instanceof HttpError&&error.status===409&&await repo.one(s.tenant,'SELECT revoke_id FROM provision_revocations WHERE tenant_id=? AND revoke_id=?',[body.revoke_id]))return provisionAdminMutation(path,body,env,s,repo,admin,id,now,{requestHash:hash});
    throw error;
  }
  return {status:200,data:JSON.parse((await repo.one(s.tenant,'SELECT result FROM provision_revocations WHERE tenant_id=? AND revoke_id=?',[body.revoke_id])).result)};
}

async function deviceBinding(row,env,s,repo,auth,ctx) {
  const enrollment=await enrollmentBinding(repo,s,row.enrollment_id);
  deny(enrollment.state==='active'&&enrollment.device_id===auth.device&&enrollment.claim_id&&enrollment.realm_epoch===ctx.epoch);
  deny(row.profile_id==='monitor'||row.device_id===auth.device&&row.device_epoch===auth.epoch&&row.claim_id===enrollment.claim_id);
  auth.allowed="d.state='active' AND c.status='active'";
  auth.realmGuard=and(auth.realmGuard,enrollmentGuard(s,enrollment));
  return enrollment;
}
export async function provisionDeviceRequest(path,body,env,s,repo,auth,id,now) {
  const kind=path.slice('/v2/provisioning/'.length);deny(path.startsWith('/v2/provisioning/')&&['status','ack'].includes(kind),400,'UNKNOWN_ROUTE');
  validateProvisionControl(kind,body);const ctx=await context(env,s,repo),row=await issuance(repo,s,body),enrollment=await deviceBinding(row,env,s,repo,auth,ctx);
  deny(row.bundle_hash===body.bundle_hash,409,'PROVISION_CONFLICT');
  const head=await readHead(repo,s,row.root_id,row.profile_id),time=await stamp(repo);
  if(kind==='status') {
    await commit(ctx,s,repo,id,time,headGuard(s,row.root_id,row.profile_id,head),[],{auth,action:'PROVISION_STATUS_VIEWED',resource:row.provision_id,kind:'read',root:row.root_id,profile:row.profile_id});
    const status=await statusValue(row,head,ctx,s,repo,repo.acceptedAt,body.local_receipt_id);
    return {schema_version:'sdc.provision.status-response.v1',status};
  }
  const previous=await repo.one(s.tenant,'SELECT * FROM provision_acks WHERE tenant_id=? AND ack_id=?',[body.ack_id]);
  if(previous) {
    deny(previous.provision_id===row.provision_id&&previous.device_id===auth.device&&previous.root_id===row.root_id);
    deny(previous.request_hash===auth.bodyHash,409,'PROVISION_CONFLICT');
    deny(stateOf(row,head,ctx,time)==='current',409,'PROVISION_CONFLICT');
    await commit(ctx,s,repo,id,time,and(headGuard(s,row.root_id,row.profile_id,head),where('?>$NOW',row.expires_at)),[],{auth,action:'PROVISION_ACK_REPLAYED',resource:row.provision_id,kind:'ack',root:row.root_id,profile:row.profile_id,replay:true});
    return {schema_version:'sdc.provision.ack-response.v1',receipt:JSON.parse(previous.result)};
  }
  deny(stateOf(row,head,ctx,time)==='current'&&row.import_expires_at>time&&body.applied_at>=row.issued_at&&body.applied_at<row.import_expires_at&&body.applied_at<=time+300000,409,'PROVISION_CONFLICT');
  deny(!await repo.one(s.tenant,'SELECT ack_id FROM provision_acks WHERE tenant_id=? AND provision_id=? AND local_receipt_id=?',[row.provision_id,body.local_receipt_id]),409,'PROVISION_CONFLICT');
  const receipt={ack_id:body.ack_id,provision_id:row.provision_id,root_id:row.root_id,bundle_hash:row.bundle_hash,local_receipt_id:body.local_receipt_id,device_id:auth.device,claim_id:enrollment.claim_id,key_id:auth.key,generation:row.generation,accepted_at:time,applied_at:body.applied_at};
  const guard=and(headGuard(s,row.root_id,row.profile_id,head),where('?>$NOW AND ?>$NOW AND ?<=$NOW+300000',row.import_expires_at,row.expires_at,body.applied_at),where('NOT EXISTS(SELECT 1 FROM provision_acks WHERE tenant_id=? AND (ack_id=? OR provision_id=? AND local_receipt_id=?))',s.tenant,body.ack_id,row.provision_id,body.local_receipt_id));
  try {await commit(ctx,s,repo,id,time,guard,[["INSERT INTO provision_acks SELECT ?,?,?,?,?,?,?,?,?,?,?,json_set(?,'$.accepted_at',$TIME),$TIME,? WHERE $COMMIT",[s.tenant,body.ack_id,row.provision_id,row.root_id,row.bundle_hash,body.local_receipt_id,auth.device,enrollment.claim_id,auth.key,row.generation,auth.bodyHash,JSON.stringify(receipt),body.applied_at]]],{auth,action:'PROVISION_ACKNOWLEDGED',resource:row.provision_id,kind:'ack',root:row.root_id,profile:row.profile_id});}
  catch(error) {
    if(error instanceof HttpError&&error.status===409&&await repo.one(s.tenant,'SELECT ack_id FROM provision_acks WHERE tenant_id=? AND ack_id=?',[body.ack_id]))return provisionDeviceRequest(path,body,env,s,repo,auth,id,now);
    throw error;
  }
  return {schema_version:'sdc.provision.ack-response.v1',receipt:JSON.parse((await repo.one(s.tenant,'SELECT result FROM provision_acks WHERE tenant_id=? AND ack_id=?',[body.ack_id])).result)};
}

/** Current central gate only; local root/secret/receipt checks remain the product owner's responsibility. */
export async function provisionDeviceGuard(env,s,repo,auth,profile) {
  if(env.PROVISION_ENABLED!=='true') {
    const unconfigured=where('NOT EXISTS(SELECT 1 FROM provision_authority WHERE singleton=1)');
    deny(await repo.db.prepare('SELECT 1 AS allowed WHERE '+unconfigured.sql).first());
    return unconfigured;
  }
  deny(['support','restart'].includes(profile));const ctx=await context(env,s,repo);
  const guard=and(ctx.realm,authorityGuard(ctx),where(`EXISTS(SELECT 1 FROM provision_heads h JOIN provision_issuances i ON i.tenant_id=h.tenant_id AND i.provision_id=h.provision_id
    JOIN provision_acks a ON a.tenant_id=i.tenant_id AND a.provision_id=i.provision_id AND a.generation=i.generation AND a.bundle_hash=i.bundle_hash
    JOIN enrollments e ON e.tenant_id=i.tenant_id AND e.enrollment_id=i.enrollment_id
    WHERE h.tenant_id=? AND h.installation_id=? AND h.environment=? AND h.device_id=? AND h.profile_id=? AND h.state='active' AND h.generation=i.generation
    AND i.realm_epoch=? AND i.policy_hash=? AND i.device_epoch=? AND i.expires_at>$NOW AND a.device_id=? AND a.key_id=?
    AND e.state='active' AND e.device_id=a.device_id AND e.claim_id=a.claim_id AND i.claim_id=e.claim_id AND e.realm_epoch=?)`,s.tenant,s.installation,s.environment,auth.device,profile,ctx.epoch,ctx.policy.hash,auth.epoch,auth.device,auth.key,ctx.epoch));
  let index=0;
  const sql=guard.sql.replaceAll('$NOW','(unixepoch()*1000)').replace(/\?/g,()=>`json_extract(provision_binding.value,'$[${index++}]')`);
  deny(index===guard.args.length,503,'PROVISION_GUARD_UNAVAILABLE');
  const packed=where(`EXISTS(SELECT 1 FROM json_each(?) provision_binding WHERE ${sql})`,canonical([guard.args]));
  deny(await repo.db.prepare('SELECT 1 AS allowed WHERE '+packed.sql).bind(...packed.args).first());return packed;
}
