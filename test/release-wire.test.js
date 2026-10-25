import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { NOW, KEY, fleetDatabase, fleetEnv, fleetRequest, accessFixture } from './support.js';
import { createConsole } from '../fleet/console.js';
import { createSupportBroker } from '../fleet/support/broker.js';
import { csrfToken } from '../fleet/access.js';
import { encryptKey, bytes } from '../fleet/crypto.js';
import { digest } from '../src/security.js';
import { canonical } from '../fleet/support/contracts.js';
import { hashReleaseTrust } from '../fleet/releases/contracts.js';
import { releaseKeyFingerprint } from '../fleet/releases/signatures.js';
import { RELEASE_ADMIN_MAX_BODY, releaseAdminMutation } from '../fleet/releases/wire.js';
import { FleetRepository } from '../fleet/repository.js';
import { adminScopeGuard } from '../fleet/tenancy.js';

// Public synthetic gold, plus one test that signs a chain with ephemeral in-memory keys. Self Console + support host, node:sqlite as D1.
const gold=JSON.parse(readFileSync(new URL('../contracts/releases/signature-vectors.json',import.meta.url),'utf8'));
const migration=readFileSync(new URL('../fleet/migrations/0018_releases.sql',import.meta.url),'utf8');
const ISSUER='https://synthetic.cloudflareaccess.com',S=gold.scope,clone=v=>structuredClone(v);
let access;
const data=async r=>{const {request_id,...v}=await r.json();return v;};
async function ok(r,status=200){assert.equal(r.status,status,JSON.stringify(await r.clone().json()));return data(r);}
async function refused(r,status,code){assert.equal(r.status,status,JSON.stringify(await r.clone().json()));if(code)assert.equal((await r.json()).code,code);}

async function setup(t,{anchor='bootstrap',enabled=true}={}) {
  const db=fleetDatabase();t.after(()=>db.close());db.sqlite.exec(migration);let now=NOW;db.clock=()=>now;
  const anchors=JSON.stringify([{...S,trust_sha256:await hashReleaseTrust(typeof anchor==='string'?gold.trusts[anchor]:anchor)}]);
  const env={...fleetEnv(db),SUPPORT_HOST:'support.invalid',SUPPORT_ENABLED:'false',REALM_EPOCH:'synthetic-release-central',RELEASE_TRUST_ANCHORS:anchors,...(enabled?{RELEASE_ENABLED:'true'}:{})};
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?,activated_at=?').run(env.REALM_EPOCH,now);
  db.sqlite.exec('INSERT INTO global_request_limits VALUES(1,100000,1000000)');
  const identity={device_id:crypto.randomUUID(),key_id:crypto.randomUUID()};
  db.sqlite.prepare("INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self',?,'self','synthetic','Synthetic release','active',?)").run(identity.device_id,now);
  db.sqlite.prepare("INSERT INTO device_credentials(tenant_id,device_id,key_id,generation,status,ciphertext,kek_id,fingerprint,created_at,realm_epoch) VALUES('self',?,?,1,'active',?,?,?,?,?)")
    .run(identity.device_id,identity.key_id,await encryptKey(env,{tenant:'self',environment:'synthetic'},identity.device_id,identity.key_id,KEY),env.KEK_ID,await digest(bytes(KEY)),now,env.REALM_EPOCH);
  const jwt=await (access??=accessFixture(fleetEnv(null),NOW)),console=createConsole(()=>now,jwt.fetcher),broker=createSupportBroker(()=>now);
  const x={db,env,now:()=>now,advance:ms=>{now+=ms;},identity};
  x.admin=async(path,body,o={})=>{
    const payload={...body,...(o.csrf===false?{}:{csrf:await csrfToken(env,{issuer:ISSUER,subject:'synthetic-owner'},now)})};
    const raw=Object.hasOwn(o,'raw')?o.raw:JSON.stringify(payload);
    return console.fetch(new Request('https://console.invalid'+(o.prefix??'')+'/admin/v1/releases/'+path,{method:'POST',headers:{'content-type':'application/json',origin:'https://console.invalid','cf-access-jwt-assertion':await jwt.token({exp:Math.floor(now/1000)+3600}),...o.headers},body:raw}),o.env??env);
  };
  x.trust=(names,o)=>x.admin('trust/adopt',{scope:S,proofs:names.map(n=>Array.isArray(n)?n:clone(gold.proofs[n]))},o);
  x.attest=(name,o)=>x.admin('attestations/adopt',{scope:S,attestation:clone(gold.attestations[name].envelope)},o);
  x.device=async(path,body,o={})=>broker.fetch(await fleetRequest('/v2/releases/'+path,body,identity,{now,host:'support.invalid'}),o.env??env);
  x.count=table=>db.sqlite.prepare(`SELECT COUNT(*) n FROM ${table}`).get().n;
  x.head=()=>db.sqlite.prepare('SELECT root_version,metadata_epoch FROM release_trust_current').get();
  return x;
}
const seed=async(x,name)=>{
  const t=gold.trusts[name];
  x.db.sqlite.prepare('INSERT INTO release_trust_versions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1)').run(S.product,S.trust_domain,S.environment,S.stream_id,t.root_version,await hashReleaseTrust(t),t.previous_trust_digest,t.metadata_epoch,t.not_before,t.expires_at,canonical(t),'['+gold.proofs[name].map(canonical).join(',')+']');
  x.db.sqlite.prepare('INSERT INTO release_trust_current VALUES(?,?,?,?,?,?,?,1)').run(S.product,S.trust_domain,S.environment,S.stream_id,t.root_version,await hashReleaseTrust(t),t.metadata_epoch);
};

test('R5a central adopts an anchored bootstrap and rotation, serves one version per read and replays only under current authority', async t => {
  const x=await setup(t);
  assert.equal((await ok(await x.trust(['bootstrap']))).code,'adopted');
  // Authority is judged at commit: membership lost or CSRF expired after the door still stores nothing.
  const membership=active=>x.db.sqlite.prepare("UPDATE admin_memberships SET active=? WHERE tenant_id='self'").run(active);
  x.db.beforeBatch=async()=>membership(0);
  await refused(await x.trust(['rotated']),403,'MEMBERSHIP_DENIED');membership(1);
  x.db.beforeBatch=async()=>x.advance(901000);
  await refused(await x.trust(['rotated']),403,'CSRF_DENIED');x.advance(-901000);
  assert.equal(x.count('release_trust_versions'),1);
  const v2=await ok(await x.trust(['rotated']));assert.deepEqual([v2.code,v2.root_version,v2.metadata_epoch],['adopted',2,1]);
  assert.equal((await ok(await x.trust(['bootstrap','rotated']))).code,'already_current');
  assert.equal((await ok(await x.trust(['rotated']))).code,'already_current');
  assert.equal(x.count('release_trust_versions'),2);
  const first=await ok(await x.device('trust',{scope:S,known_root_version:0}));
  assert.deepEqual([first.root_version,first.current_root_version],[1,2]);assert.equal(canonical(first.proof[0]),canonical(gold.proofs.bootstrap[0]));
  assert.equal((await ok(await x.device('trust',{scope:S,known_root_version:1}))).root_version,2);
  const done=await ok(await x.device('trust',{scope:S,known_root_version:2}));assert.deepEqual([done.root_version,done.proof],[null,null]);
  assert.equal((await ok(await x.device('attestations/current',{scope:S}))).attestation,null);
  assert.equal((await ok(await x.attest('current'))).code,'adopted');
  assert.equal((await ok(await x.attest('current'))).code,'already_current');
  const served=await ok(await x.device('attestations/current',{scope:S}));
  assert.equal(canonical(served.attestation),canonical(gold.attestations.current.envelope));
  // Same Core re-attested later: one binding, the latest issued_at is served.
  assert.equal((await ok(await x.attest('refreshed'))).code,'adopted');
  assert.equal(canonical((await ok(await x.device('attestations/current',{scope:S}))).attestation),canonical(gold.attestations.refreshed.envelope));
  assert.equal(x.count('release_bindings'),1);
  const read=await ok(await x.admin('read',{scope:S}));assert.deepEqual([read.current.root_version,read.binding_count],[2,1]);
  // A replay is not a receipt: it passes the same commit-time authority.
  x.db.beforeBatch=async()=>membership(0);
  await refused(await x.trust(['rotated']),403,'MEMBERSHIP_DENIED');membership(1);
  x.db.beforeBatch=async()=>membership(0);
  await refused(await x.attest('current'),403,'MEMBERSHIP_DENIED');membership(1);
  x.db.beforeBatch=async()=>x.advance(901000);
  await refused(await x.attest('current'),403,'CSRF_DENIED');
});

test('R5a central catches up an old head through an expired intermediate and stores nothing for a broken chain', async t => {
  const x=await setup(t,{anchor:'expired-bootstrap'});await seed(x,'expired-bootstrap');
  // Final root expired: rejected and nothing saved.
  await refused(await x.trust(['expired-intermediate']),401);assert.equal(x.count('release_trust_versions'),1);
  const tampered=clone(gold.proofs['expired-intermediate']);tampered.forEach(e=>{e.signature=e.signature.slice(0,-2)+(e.signature.endsWith('AA')?'BA':'AA');});
  await refused(await x.trust([tampered,'fresh-after-expired']),401);assert.equal(x.count('release_trust_versions'),1);
  x.db.failSQL=/UPDATE release_trust_current/;
  assert.equal((await x.trust(['expired-intermediate','fresh-after-expired'])).status,503);
  assert.deepEqual([x.count('release_trust_versions'),x.head().root_version],[1,1]);
  // Late failure: the audit row is written after every chain step and still rolls them all back.
  x.db.failSQL=/INSERT INTO audit_events/;
  assert.equal((await x.trust(['expired-intermediate','fresh-after-expired'])).status,503);
  assert.deepEqual([x.count('release_trust_versions'),x.head().root_version],[1,1]);
  const adopted=await ok(await x.trust(['expired-intermediate','fresh-after-expired']));
  assert.deepEqual([adopted.code,adopted.root_version,x.count('release_trust_versions')],['adopted',3,3]);
});

test('R5a central refuses forks, version skips and lost races and accepts the 32-step gold bound', async t => {
  const x=await setup(t);
  // Without a head only the anchored bootstrap is accepted.
  await refused(await x.trust(['rotated']),401,'RELEASE_SIGNATURE_SCOPE_DENIED');
  assert.equal(x.count('release_trust_versions'),0);
  await ok(await x.trust(['bootstrap']));
  await refused(await x.trust(['recovery']),409);
  const chain=gold.positive.find(p=>p.name==='32-step bound including known replays');
  assert.equal((await ok(await x.trust(chain.proofs))).root_version,2);assert.equal(x.count('release_trust_versions'),2);
  await refused(await x.trust([...chain.proofs,'rotated']),400,'RELEASE_INVALID_CONTRACT');
  // A different version-2 payload (fork) is a conflict against the stored immutable digest.
  await refused(await x.trust(['overlap']),409,'RELEASE_CONFLICT');
  await refused(await x.trust(['same version different payload']),409);
  assert.equal(x.count('release_trust_versions'),2);
});

test('R5a central concurrent adoption keeps one winner and the loser stores nothing', async t => {
  const x=await setup(t);await ok(await x.trust(['bootstrap']));
  x.db.beforeBatch=async()=>{x.db.beforeBatch=null;assert.equal((await ok(await x.trust(['overlap']))).code,'adopted');};
  await refused(await x.trust(['rotated']),409,'RELEASE_CONFLICT');
  assert.equal(x.head().root_version,2);assert.equal(x.count('release_trust_versions'),2);
});

test('R5a central binds Trust, attestation and signer freshness to the commit and hides attestations of an older Trust', async t => {
  const x=await setup(t);await ok(await x.trust(['bootstrap']));await ok(await x.trust(['rotated']));
  // Expiry passes between verification and commit.
  x.db.beforeBatch=async()=>{x.advance(60000);};
  await refused(await x.attest('current'),409,'RELEASE_CONFLICT');x.advance(-60000);
  assert.deepEqual([x.count('release_bindings'),x.count('release_attestations')],[0,0]);
  await ok(await x.attest('current'));
  // A newer attestation lands between the device read and its commit.
  x.db.beforeBatch=async()=>{x.db.beforeBatch=null;await ok(await x.attest('refreshed'));};
  await refused(await x.device('attestations/current',{scope:S}),409);
  x.advance(121000);assert.equal((await ok(await x.device('attestations/current',{scope:S}))).attestation,null);x.advance(-121000);
  // Recovery Trust (epoch 2): the old Trust's rows are not served until re-verified; the binding survives.
  await ok(await x.trust(['recovery']));
  assert.equal((await ok(await x.device('attestations/current',{scope:S}))).attestation,null);
  await refused(await x.attest('current'),401);
  assert.equal((await ok(await x.attest('after-recovery'))).code,'adopted');
  assert.equal(canonical((await ok(await x.device('attestations/current',{scope:S}))).attestation),canonical(gold.attestations['after-recovery'].envelope));
  assert.equal(x.count('release_bindings'),1);
});

test('R5a central stays off, anchored, self-only and realm-bound', async t => {
  const x=await setup(t,{enabled:false});
  await refused(await x.trust(['bootstrap']),403,'RELEASE_SCOPE_DENIED');
  await refused(await x.device('trust',{scope:S,known_root_version:0}),403,'RELEASE_SCOPE_DENIED');
  const on={...x.env,RELEASE_ENABLED:'true'};
  await refused(await x.trust(['bootstrap'],{env:{...on,RELEASE_TRUST_ANCHORS:JSON.stringify([{...S,trust_sha256:await hashReleaseTrust(gold.trusts.rotated)}])}}),401,'RELEASE_SIGNATURE_SCOPE_DENIED');
  await refused(await x.admin('read',{scope:{...S,stream_id:'other'}},{env:on}),403,'RELEASE_SCOPE_DENIED');
  await refused(await x.trust(['bootstrap'],{env:{...on,ENVIRONMENT:'other'}}),403);
  await refused(await x.trust(['bootstrap'],{env:{...on,REALM_EPOCH:undefined}}),403);
  await refused(await x.trust(['bootstrap'],{env:on,csrf:false}),403,'CSRF_DENIED');
  await refused(await x.trust(['bootstrap'],{env:on,prefix:'/tenants/tenant-a/installation-a'}),403);
  assert.equal(x.count('release_trust_versions'),0);
  await ok(await x.trust(['bootstrap'],{env:on}));
  x.db.sqlite.prepare('UPDATE realm_settings SET quarantine=1').run();
  await refused(await x.trust(['rotated'],{env:on}),403);
  await refused(await x.device('trust',{scope:S,known_root_version:0},{env:on}),403);
  x.db.sqlite.prepare('UPDATE realm_settings SET quarantine=0').run();
  // Device authority is judged at commit too: a credential revoked after verification is refused.
  x.db.beforeBatch=async()=>x.db.sqlite.prepare("UPDATE device_credentials SET status='revoked'").run();
  await refused(await x.device('trust',{scope:S,known_root_version:0},{env:on}),403,'DEVICE_DENIED');
  x.db.sqlite.prepare("UPDATE device_credentials SET status='active'").run();
  // Existing device-tenant quota: the first read spends the only unit, the second is refused.
  x.db.sqlite.prepare("UPDATE request_limits SET fleet_day=1 WHERE tenant_id='self'").run();
  await ok(await x.device('trust',{scope:S,known_root_version:0},{env:on}));
  await refused(await x.device('trust',{scope:S,known_root_version:0},{env:on}),429,'REQUEST_LIMIT');
});

test('R5a central admin reader takes the largest legal body only on the release route and keeps strict JSON', async t => {
  const x=await setup(t),csrf=await csrfToken(x.env,{issuer:ISSUER,subject:'synthetic-owner'},NOW);
  const sized=n=>{const head=`{"csrf":"${csrf}","proofs":[],"scope":${JSON.stringify(S)},"pad":"`;return head+'x'.repeat(n-head.length-2)+'"}';};
  await refused(await x.admin('trust/adopt',null,{raw:sized(RELEASE_ADMIN_MAX_BODY)}),400,'RELEASE_INVALID_CONTRACT');
  await refused(await x.admin('trust/adopt',null,{raw:sized(RELEASE_ADMIN_MAX_BODY+1)}),413,'BODY_TOO_LARGE');
  const other=await createConsole(()=>NOW,(await access).fetcher).fetch(new Request('https://console.invalid/admin/v1/diagnostics/consents/read',{method:'POST',headers:{'content-type':'application/json',origin:'https://console.invalid','cf-access-jwt-assertion':await (await access).token()},body:sized(16385)}),x.env);
  await refused(other,413,'BODY_TOO_LARGE');
  const body=JSON.stringify({csrf,scope:S,proofs:[gold.proofs.bootstrap]});
  await refused(await x.admin('trust/adopt',null,{raw:'﻿'+body}),400,'INVALID_JSON');
  await refused(await x.admin('trust/adopt',null,{raw:body.replace('"scope":','"scope":{},"scope":')}),400,'INVALID_JSON');
  await refused(await x.admin('trust/adopt',null,{raw:new Uint8Array([0x7b,0xff,0x7d])}),400,'INVALID_UTF8');
  await refused(await x.admin('trust/adopt',null,{raw:'{"a":'.repeat(9)+'1'+'}'.repeat(9)}),400,'INVALID_JSON');
  // The largest gold proof (62845 bytes, other scope) passes the reader and is judged by the verifier, not refused as too large.
  const max=gold.proofs['maximum-rotation'];assert.ok(JSON.stringify(max).length>16384);
  await refused(await x.admin('trust/adopt',{scope:S,proofs:[max]}),401);
  assert.equal(x.count('release_trust_versions'),0);
});

test('R5a central keeps an existing binding for another Core and refuses the attestation at read and at commit', async t => {
  const x=await setup(t);await ok(await x.trust(['bootstrap']));await ok(await x.trust(['rotated']));
  const other='f'.repeat(64),bind=()=>x.db.sqlite.prepare('INSERT INTO release_bindings VALUES(?,?,?,?,42,?,1,1)').run(S.product,S.trust_domain,S.environment,S.stream_id,other);
  // Written between the independent read and the commit: only the commit guard can see it.
  x.db.beforeBatch=async()=>bind();
  await refused(await x.attest('current'),409,'RELEASE_CONFLICT');
  await refused(await x.attest('current'),409,'RELEASE_CONFLICT');
  assert.equal(x.count('release_attestations'),0);
  assert.equal(x.db.sqlite.prepare('SELECT release_id FROM release_bindings').get().release_id,other);
});

test('R5a central adopts the largest gold proof for the anchored maximum scope through verification into storage', async t => {
  // Handler-level: the Console CSRF token encodes 10-digit seconds, so maximum_now cannot pass the HTTP door; the reader bound is covered above.
  const db=fleetDatabase();t.after(()=>db.close());db.sqlite.exec(migration);const M=gold.maximum_scope,now=gold.maximum_now,MAX=Number.MAX_SAFE_INTEGER;db.clock=()=>now;
  const env={...fleetEnv(db),ENVIRONMENT:M.environment,REALM_EPOCH:'synthetic-release-central',RELEASE_ENABLED:'true',RELEASE_TRUST_ANCHORS:JSON.stringify([{...M,trust_sha256:await hashReleaseTrust(gold.trusts['maximum-bootstrap'])}])};
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?,activated_at=1').run(env.REALM_EPOCH);
  db.sqlite.exec('INSERT INTO global_request_limits VALUES(1,100000,1000000)');
  db.sqlite.prepare("UPDATE installations SET environment=? WHERE tenant_id='self'").run(M.environment);
  // Fixture only: gold has no chain from version 1 to this head, so the sequencing triggers are lifted for the seed and restored.
  const b=gold.trusts['maximum-bootstrap'],bd=await hashReleaseTrust(b),triggers=migration.match(/CREATE TRIGGER release_trust_(versions_sequential|current_first)[\s\S]*?END;/g);
  assert.equal(triggers.length,2);db.sqlite.exec('DROP TRIGGER release_trust_versions_sequential; DROP TRIGGER release_trust_current_first;');
  db.sqlite.prepare('INSERT INTO release_trust_versions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1)').run(M.product,M.trust_domain,M.environment,M.stream_id,b.root_version,bd,b.previous_trust_digest,b.metadata_epoch,b.not_before,b.expires_at,canonical(b),'[]');
  db.sqlite.prepare('INSERT INTO release_trust_current VALUES(?,?,?,?,?,?,?,1)').run(M.product,M.trust_domain,M.environment,M.stream_id,b.root_version,bd,b.metadata_epoch);
  db.sqlite.exec(triggers.join('\n'));
  const s={tenant:'self',installation:'self',environment:M.environment},identity={issuer:ISSUER,subject:'synthetic-owner',expiresAt:MAX,csrfExpiresAt:MAX};
  const current=adminScopeGuard(env,s,identity);
  identity.guard={sql:`(${current.sql}) AND EXISTS(SELECT 1 FROM admin_memberships WHERE tenant_id=? AND issuer=? AND subject=? AND active=1 AND role='operator_owner')`,args:[...current.args,'self',ISSUER,'synthetic-owner']};
  const proof=clone(gold.proofs['maximum-rotation']);assert.equal(gold.measurements.maximum_proof_bytes,62845);assert.ok(('['+proof.map(canonical).join(',')+']').length<=98304);
  const result=await releaseAdminMutation('/admin/v1/releases/trust/adopt',{scope:M,proofs:[proof]},env,s,new FleetRepository(db,()=>now,{tenant:'self',globalLimits:true}),identity,crypto.randomUUID(),now);
  assert.deepEqual([result.code,result.root_version],['adopted',MAX]);
  assert.equal(db.sqlite.prepare('SELECT length(proof) n FROM release_trust_versions WHERE root_version=?').get(MAX).n,gold.measurements.maximum_proof_bytes);
});

test('R5a central release route refuses media, encoding and empty bodies before storing anything', async t => {
  const x=await setup(t),tables=()=>['release_trust_versions','release_trust_current','release_bindings','release_attestations'].map(x.count);
  const body={scope:S,proofs:[clone(gold.proofs.bootstrap)]};
  await refused(await x.admin('trust/adopt',body,{headers:{'content-type':'text/plain'}}),415,'UNSUPPORTED_MEDIA');
  await refused(await x.admin('trust/adopt',body,{headers:{'content-type':'application/json; charset=latin1'}}),415,'UNSUPPORTED_MEDIA');
  await refused(await x.admin('trust/adopt',body,{headers:{'content-encoding':'gzip'}}),415,'UNSUPPORTED_ENCODING');
  await refused(await x.admin('trust/adopt',null,{raw:null}),400,'EMPTY_BODY');
  assert.deepEqual(tables(),[0,0,0,0]);
  assert.equal((await ok(await x.trust(['bootstrap']))).code,'adopted');
  await refused(await x.admin('attestations/adopt',{scope:S,attestation:clone(gold.attestations.current.envelope)},{headers:{'content-type':'application/xml'}}),415,'UNSUPPORTED_MEDIA');
  await refused(await x.admin('attestations/adopt',null,{raw:null}),400,'EMPTY_BODY');
  assert.deepEqual(tables(),[1,1,0,0]);
});

test('R5a central adopts a same-epoch version 3 and re-verifies attestations under the new Trust', async t => {
  // Ephemeral synthetic keys, generated here only; private keys are non-extractable and never stored or printed.
  const pair=()=>crypto.subtle.generateKey({name:'RSA-PSS',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},false,['sign','verify']);
  const keys=await Promise.all([pair(),pair(),pair(),pair()]);
  const record=async k=>{const spki=Buffer.from(await crypto.subtle.exportKey('spki',k.publicKey)).toString('base64url');return {kid:await releaseKeyFingerprint(spki),spki,key:k.privateKey};};
  const [roots,release]=[await Promise.all(keys.slice(0,3).map(record)).then(r=>r.sort((a,b)=>a.kid<b.kid?-1:1)),await record(keys[3])];
  const sign=async(signer,purpose,json)=>({alg:'PS256',kid:signer.kid,purpose,payload:Buffer.from(json).toString('base64url'),
    signature:Buffer.from(await crypto.subtle.sign({name:'RSA-PSS',saltLength:32},signer.key,new TextEncoder().encode(`SDC-SIGNED-v1\n${purpose}\n${signer.kid}\n${json}`))).toString('base64url')});
  const g=gold.trusts.bootstrap,v1={...clone(g),root_keys:roots.map(({kid,spki})=>({kid,spki})),release_keys:[{...g.release_keys[0],kid:release.kid,spki:release.spki}]};
  const next=async t=>({...clone(t),root_version:t.root_version+1,previous_trust_digest:await hashReleaseTrust(t)});
  const v2=await next(v1),v3=await next(v2);assert.deepEqual([v2.metadata_epoch,v3.metadata_epoch,v3.recovery],[1,1,null]);
  const proof=t=>Promise.all(roots.slice(0,2).map(r=>sign(r,'release-root',canonical(t))));
  const p=gold.attestations.current.envelope.payload,attestation=await sign(release,'release-attestation',Buffer.from(p,'base64url').toString());
  const x=await setup(t,{anchor:v1}),adopt=()=>x.admin('attestations/adopt',{scope:S,attestation:clone(attestation)}),served=async()=>(await ok(await x.device('attestations/current',{scope:S}))).attestation;
  await refused(await x.trust(['bootstrap']),401);
  for(const v of [v1,v2])assert.equal((await ok(await x.trust([await proof(v)]))).code,'adopted');
  assert.equal((await ok(await adopt())).code,'adopted');assert.equal(canonical(await served()),canonical(attestation));
  const r3=await ok(await x.trust([await proof(v3)]));assert.deepEqual([r3.code,r3.root_version,r3.metadata_epoch],['adopted',3,1]);
  assert.deepEqual({...x.head()},{root_version:3,metadata_epoch:1});
  const step=await ok(await x.device('trust',{scope:S,known_root_version:2}));assert.deepEqual([step.root_version,step.current_root_version],[3,3]);
  // The v2-verified row is not served under v3; the unchanged release key re-verifies the same envelope and keeps one binding.
  assert.equal(await served(),null);
  assert.equal((await ok(await adopt())).code,'adopted');assert.equal(canonical(await served()),canonical(attestation));
  assert.deepEqual([x.count('release_trust_versions'),x.count('release_bindings'),x.count('release_attestations')],[3,1,2]);
});
