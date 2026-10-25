import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fleetDatabase } from './support.js';
import { canonical } from '../fleet/support/contracts.js';
import { hashReleaseTrust } from '../fleet/releases/contracts.js';
import { trustSteps, selectCurrent, selectionIs } from '../fleet/releases/state.js';
import { permitted } from '../fleet/diagnostics/shared.js';
import { NOW } from './support.js';

// Public synthetic gold only; no key is generated. SQLite here is node:sqlite, not the production D1 engine.
const gold=JSON.parse(readFileSync(new URL('../contracts/releases/signature-vectors.json',import.meta.url),'utf8'));
const migration=readFileSync(new URL('../fleet/migrations/0018_releases.sql',import.meta.url),'utf8');
const S=gold.scope,scopeArgs=[S.product,S.trust_domain,S.environment,S.stream_id];

async function setup(t) {
  const db=fleetDatabase();t.after(()=>db.close());db.sqlite.exec(migration);
  const run=(sql,...args)=>db.sqlite.prepare(sql).run(...args),get=(sql,...args)=>db.sqlite.prepare(sql).get(...args);
  const version=async(name,proof=gold.proofs[name])=>{
    const t=gold.trusts[name],digest=await hashReleaseTrust(t);
    run(`INSERT INTO release_trust_versions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1)`,...scopeArgs,t.root_version,digest,t.previous_trust_digest,t.metadata_epoch,t.not_before,t.expires_at,canonical(t),'['+proof.map(canonical).join(',')+']');
    return {t,digest};
  };
  return {db,run,get,version};
}
const raises=(fn,code)=>assert.throws(fn,error=>String(error.message).includes(code));

test('R5a central storage keeps the Trust chain sequential, the head monotonic and every row append-only', async t => {
  const x=await setup(t);
  raises(()=>x.run(`INSERT INTO release_trust_current VALUES(?,?,?,?,1,?,1,1)`,...scopeArgs,'a'.repeat(64)),'RELEASE_TRUST_SEQUENCE');
  await assert.rejects(x.version('rotated'),error=>String(error.message).includes('RELEASE_TRUST_SEQUENCE'));
  const v1=await x.version('bootstrap');
  x.run(`INSERT INTO release_trust_current VALUES(?,?,?,?,1,?,1,1)`,...scopeArgs,v1.digest);
  await assert.rejects(x.version('recovery'),error=>String(error.message).includes('RELEASE_TRUST_SEQUENCE'));
  const v2=await x.version('rotated'),v3=await x.version('recovery');
  // The head cannot skip, move to another digest, go back or be deleted to re-bootstrap a lower floor.
  raises(()=>x.run('UPDATE release_trust_current SET root_version=3,trust_digest=?,metadata_epoch=2',v3.digest),'RELEASE_TRUST_SEQUENCE');
  raises(()=>x.run('UPDATE release_trust_current SET root_version=2,trust_digest=?,metadata_epoch=1',v3.digest),'RELEASE_TRUST_SEQUENCE');
  x.run('UPDATE release_trust_current SET root_version=2,trust_digest=?,metadata_epoch=1',v2.digest);
  raises(()=>x.run('UPDATE release_trust_current SET root_version=1,trust_digest=?,metadata_epoch=1',v1.digest),'RELEASE_TRUST_SEQUENCE');
  raises(()=>x.run('DELETE FROM release_trust_current'),'RELEASE_IMMUTABLE');
  raises(()=>x.run("UPDATE release_trust_versions SET proof='[]'"),'RELEASE_IMMUTABLE');
  raises(()=>x.run('DELETE FROM release_trust_versions WHERE root_version=3'),'RELEASE_IMMUTABLE');
  // The stored Trust must be the row it claims to be.
  const forged={...gold.trusts.overlap,root_version:3,previous_trust_digest:v2.digest};
  assert.throws(()=>x.run(`INSERT INTO release_trust_versions VALUES(?,?,?,?,3,?,?,1,?,?,?,'[]',1)`,...scopeArgs,'b'.repeat(64),v2.digest,forged.not_before,forged.expires_at,canonical(gold.trusts.overlap)));
  assert.equal(x.get('SELECT root_version FROM release_trust_current').root_version,2);
  assert.equal(x.get('SELECT COUNT(*) n FROM release_trust_versions').n,3);
});

test('R5a central bindings are immutable and an attestation row must match its binding and Trust epoch', async t => {
  const x=await setup(t),v1=await x.version('bootstrap'),a=gold.attestations.current;
  x.run('INSERT INTO release_bindings VALUES(?,?,?,?,42,?,1,1)',...scopeArgs,a.release_id);
  raises(()=>x.run("UPDATE release_bindings SET release_id=?",'c'.repeat(64)),'RELEASE_IMMUTABLE');
  raises(()=>x.run('DELETE FROM release_bindings'),'RELEASE_IMMUTABLE');
  assert.throws(()=>x.run('INSERT INTO release_bindings VALUES(?,?,?,?,42,?,1,1)',...scopeArgs,'c'.repeat(64)));
  const insert=(release,epoch)=>x.run(`INSERT INTO release_attestations VALUES(?,?,?,?,?,?,42,?,?,?,1,1,9,1,9,?,1)`,a.manifest_digest,v1.digest,...scopeArgs,release,epoch,a.envelope.kid,canonical(a.envelope));
  raises(()=>insert('c'.repeat(64),1),'RELEASE_BINDING_CONFLICT');
  raises(()=>insert(a.release_id,2),'RELEASE_BINDING_CONFLICT');
  insert(a.release_id,1);
  raises(()=>x.run('UPDATE release_attestations SET expires_at=99'),'RELEASE_IMMUTABLE');
  raises(()=>x.run('DELETE FROM release_attestations'),'RELEASE_IMMUTABLE');
});

test('R5a central 32-step adoption stays within the D1 bind limit and rolls back as one batch', async t => {
  const x=await setup(t),v1=await x.version('bootstrap');
  x.run(`INSERT INTO release_trust_current VALUES(?,?,?,?,1,?,1,1)`,...scopeArgs,v1.digest);
  // Shape bound: 32 synthetic consecutive steps (values need not be signed here; the SQL layer is under test).
  const steps=[];let previous=v1.digest;
  for(let n=2;n<=33;n++){const value={...gold.trusts.rotated,root_version:n,previous_trust_digest:previous},digest=await hashReleaseTrust(value);steps.push({value,digest,trust:canonical(value),proof:'[]'});previous=digest;}
  const writes=trustSteps(S,steps,{root_version:1,trust_digest:v1.digest});
  assert.equal(writes.length,64);
  for(const [,args] of writes)assert.ok(args.length+2<=100,'each statement binds its own values plus the commit id');
  const statements=writes.map(([sql,args])=>x.db.prepare(sql.replaceAll('$TIME','1').replaceAll('$COMMIT','1=1')).bind(...args));
  x.db.failSQL=/UPDATE release_trust_current/;
  await assert.rejects(x.db.batch(statements),/SYNTHETIC_DB_FAILURE/);
  assert.equal(x.get('SELECT COUNT(*) n FROM release_trust_versions').n,1);
  // Failure after all 64 writes (a final statement violating a CHECK) still rolls every step back.
  const late=[...writes.map(([sql,args])=>x.db.prepare(sql.replaceAll('$TIME','1').replaceAll('$COMMIT','1=1')).bind(...args)),x.db.prepare("INSERT INTO release_bindings VALUES('x','x','x','x',0,'bad',1,1)")];
  await assert.rejects(x.db.batch(late),/CHECK constraint failed/);
  assert.equal(x.get('SELECT COUNT(*) n FROM release_trust_versions').n,1);
  assert.equal(x.get('SELECT root_version FROM release_trust_current').root_version,1);
  await x.db.batch(writes.map(([sql,args])=>x.db.prepare(sql.replaceAll('$TIME','1').replaceAll('$COMMIT','1=1')).bind(...args)));
  assert.equal(x.get('SELECT root_version FROM release_trust_current').root_version,33);
});

test('R5a central serves the highest valid candidate and falls back when the top one is no longer valid', async t => {
  const x=await setup(t),v1=await x.version('bootstrap'),kid='e'.repeat(64),head={trust_digest:v1.digest,root_version:1};let now=NOW;x.db.clock=()=>now;
  x.run(`INSERT INTO release_trust_current VALUES(?,?,?,?,1,?,1,1)`,...scopeArgs,v1.digest);
  const row=(seq,manifest,{expires=NOW+600000,signerExpires=NOW+600000,issued=NOW-1000}={})=>{
    const release=String(seq%10).repeat(64);
    x.run('INSERT OR IGNORE INTO release_bindings VALUES(?,?,?,?,?,?,1,1)',...scopeArgs,seq,release);
    x.run('INSERT INTO release_attestations VALUES(?,?,?,?,?,?,?,?,1,?,?,?,?,?,?,?,1)',manifest,v1.digest,...scopeArgs,seq,release,kid,issued,issued,expires,NOW-1000,signerExpires,JSON.stringify({kid}));
  };
  const chosen=async()=>(await selectCurrent(x.db,S,head,0))?.manifest_digest??null;
  row(42,'a'.repeat(64));row(43,'b'.repeat(64),{expires:NOW+5000});row(44,'c'.repeat(64),{signerExpires:NOW+5000});row(45,'d'.repeat(64),{issued:NOW+60000});
  assert.equal(await chosen(),'c'.repeat(64));
  assert.equal(await permitted({db:x.db},selectionIs(S,head,0,'c'.repeat(64))),true);
  assert.equal(await permitted({db:x.db},selectionIs(S,head,0,'a'.repeat(64))),false);
  // 44's signer and 43's own expiry pass; 45 is not yet valid; 42 is the next valid one.
  now=NOW+5000;assert.equal(await chosen(),'a'.repeat(64));
  now=NOW+600000;assert.equal(await chosen(),null);
  assert.equal(await permitted({db:x.db},selectionIs(S,head,0,null)),true);
});

test('R5a central never serves past the current Trust window or under another Trust digest of the same epoch', async t => {
  const x=await setup(t),v1=await x.version('bootstrap'),v2=await x.version('rotated'),kid='e'.repeat(64);let now=NOW;x.db.clock=()=>now;
  x.run(`INSERT INTO release_trust_current VALUES(?,?,?,?,1,?,1,1)`,...scopeArgs,v1.digest);
  // An attestation row that outlives its Trust (validateReleaseAttestation does not cap it at the Trust expiry).
  const late=v1.t.expires_at+600000,manifest='f'.repeat(64),head={root_version:1,trust_digest:v1.digest};
  x.run('INSERT INTO release_bindings VALUES(?,?,?,?,50,?,1,1)',...scopeArgs,'5'.repeat(64));
  x.run('INSERT INTO release_attestations VALUES(?,?,?,?,?,?,50,?,1,?,?,?,?,?,?,?,1)',manifest,v1.digest,...scopeArgs,'5'.repeat(64),kid,NOW-1000,NOW-1000,late,NOW-1000,late,JSON.stringify({kid}));
  const chosen=async h=>(await selectCurrent(x.db,S,h,0))?.manifest_digest??null;
  now=v1.t.expires_at-1000;assert.equal(await chosen(head),manifest);
  // Read before, commit after the Trust expiry: the same CAS is now false and a new read finds nothing.
  const cas=selectionIs(S,head,0,manifest);now=v1.t.expires_at;
  assert.equal(await permitted({db:x.db},cas),false);assert.equal(await chosen(head),null);
  // Same metadata epoch, different Trust digest: the old Trust's rows are not candidates (an epoch-only filter would serve them).
  now=NOW;assert.equal(v1.t.metadata_epoch,v2.t.metadata_epoch);
  assert.equal(await chosen(head),manifest);assert.equal(await chosen({root_version:2,trust_digest:v2.digest}),null);
});
