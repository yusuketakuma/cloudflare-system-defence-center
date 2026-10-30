import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, symlinkSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { fleetDatabase } from './support.js';
import { provisionPolicy, canonical } from '../fleet/provision-contracts.js';
import { runAuthorityOperator, validateAuthorityApproval, authorityProxyConfig } from '../fleet/provision-operator.js';
import { superviseAuthorityOperator } from '../fleet/provision-operator-cli.js';
import { applyPolicy } from '../fleet/releases/apply.js';
import { APPLY_PURPOSES } from '../fleet/releases/apply-wire.js';

async function approval() {
  const policy={schema_version:'sdc.provision.policy.v1',issuer_ref:'synthetic-operator',
    policy_revision:crypto.randomUUID(),channel_ref:'authenticated-console-manual-v1',
    profiles:[{profile_id:'monitor',origin:'https://ingest.invalid',audience:'sdc:synthetic',pins:[]}]};
  const env={ENVIRONMENT:'synthetic',REALM_EPOCH:'synthetic-operator-realm',CONSOLE_HOST:'console.invalid',
    PROVISION_ENABLED:'true',PROVISION_POLICY:JSON.stringify(policy)};
  return {schema_version:'sdc.provision.authority-approval.v1',approval_id:crypto.randomUUID(),
    target:{account_id:'a1'.repeat(16),database_id:crypto.randomUUID(),database_name:'synthetic-only'},
    env,policy_hash:(await provisionPolicy(env)).hash,expected_policy_hash:null,expected_policy_revision:null,
    impact:'revoke-all-active-provision-heads'};
}
const raw=JSON.stringify;
function connection(t) {
  const db=fleetDatabase();t.after(()=>db.close());
  db.sqlite.prepare('UPDATE realm_settings SET initialized=1,quarantine=0,realm_epoch=?').run('synthetic-operator-realm');
  let opens=0,disposals=0;
  return {db,opens:()=>opens,disposals:()=>disposals,openDatabase:async()=>{
    opens++;return {db,dispose:async()=>{disposals++;}};
  }};
}

test('provision operator validates policy and explicit global impact offline, without opening a proxy',async()=>{
  const value=await approval();let opens=0;
  const result=await runAuthorityOperator(raw(value),{openDatabase:()=>{opens++;throw Error('must not run');}});
  assert.equal(result.state,'validated-not-applied');assert.equal(opens,0);
  assert.deepEqual(Object.keys(result).sort(),['approval_id','impact','policy_hash','state']);
  assert.equal((await validateAuthorityApproval(raw(value))).approval_id,value.approval_id);
});

test('provision operator proxy config contains only the approved D1 binding, with no Worker routes or secrets',async()=>{
  const value=await approval(),config=authorityProxyConfig({...value.target,vars:{SECRET:'synthetic-private-canary'},routes:['*']});
  assert.deepEqual(Object.keys(config).sort(),['account_id','compatibility_date','d1_databases','name','preview_urls','workers_dev']);
  assert.equal(config.workers_dev,false);assert.equal(config.preview_urls,false);
  assert.equal(config.d1_databases.length,1);
  assert.deepEqual(config.d1_databases[0],{binding:'FLEET_DB',database_id:value.target.database_id,
    database_name:value.target.database_name,remote:true});
  assert.equal(JSON.stringify(config).includes('synthetic-private-canary'),false);
});

test('provision operator rejects unapproved targets, flag changes, private fields and hash substitution before I/O',async()=>{
  const original=await approval();let opens=0;
  const changed=[v=>{v.target.database_id='invalid';},v=>{v.env.PROVISION_ENABLED='false';},
    v=>{v.env.FLEET_KEK='synthetic-secret-canary';},v=>{v.policy_hash='00'.repeat(32);},
    v=>{v.expected_policy_revision=crypto.randomUUID();},v=>{v.impact='one-device';},
    v=>{v.target.url='https://untrusted.invalid';},v=>{v.approval_id='invalid';}];
  for(const change of changed) {
    const value=structuredClone(original);change(value);
    await assert.rejects(runAuthorityOperator(raw(value),{apply:true,confirmHuman:true,reason:'test',
      openDatabase:()=>{opens++;}}));
  }
  await assert.rejects(runAuthorityOperator(raw(original),{apply:true,openDatabase:()=>{opens++;}}));
  await assert.rejects(validateAuthorityApproval(raw(original).replace('"target":','"approval_id":"duplicate","target":')));
  assert.equal(opens,0);
});

test('provision operator uses the real authority helper once and exact approval replay preserves the receipt',async t=>{
  const x=connection(t),value=await approval(),options={apply:true,confirmHuman:true,reason:'synthetic-approval',openDatabase:x.openDatabase};
  for(let i=0;i<2;i++) {
    const result=await runAuthorityOperator(raw(value),options);
    assert.equal(result.state,'configured');assert.equal(result.cleanup,'confirmed');
    assert.equal(result.policy_hash,value.policy_hash);
  }
  assert.equal(x.opens(),2);assert.equal(x.disposals(),2);
  assert.equal(x.db.sqlite.prepare('SELECT count(*) n FROM provision_authority_receipts').get().n,1);
  assert.equal(x.db.sqlite.prepare('SELECT policy_hash FROM provision_authority').get().policy_hash,value.policy_hash);
});

test('provision operator holds stale baseline and realm mismatch, with cleanup and no automatic retry',async t=>{
  const x=connection(t),value=await approval(),options={apply:true,confirmHuman:true,reason:'synthetic',openDatabase:x.openDatabase};
  assert.equal((await runAuthorityOperator(raw(value),options)).state,'configured');
  value.approval_id=crypto.randomUUID();
  assert.equal((await runAuthorityOperator(raw(value),options)).state,'unknown');
  assert.equal(x.opens(),2);assert.equal(x.disposals(),2);
  assert.equal(x.db.sqlite.prepare('SELECT count(*) n FROM provision_authority_receipts').get().n,1);
  value.env.REALM_EPOCH='different-realm';
  assert.equal((await runAuthorityOperator(raw(value),options)).state,'unknown');
  assert.equal(x.disposals(),3);
});

test('provision operator reports committed-but-unknown outcome after ACK loss and does not repeat the batch',async t=>{
  const x=connection(t),value=await approval();
  const options={apply:true,confirmHuman:true,reason:'synthetic',openDatabase:x.openDatabase};
  x.db.afterCommit=()=>{throw Error('synthetic ACK loss');};
  const first=await runAuthorityOperator(raw(value),options);
  assert.equal(first.state,'unknown');assert.equal(first.approval_id,value.approval_id);assert.equal(first.cleanup,'confirmed');
  assert.equal(x.opens(),1);
  const again=await runAuthorityOperator(raw(value),options);
  assert.equal(again.state,'configured');
  assert.equal(x.db.sqlite.prepare('SELECT count(*) n FROM provision_authority_receipts').get().n,1);
});

test('provision operator keeps configured outcome separate from disposal failure',async t=>{
  const x=connection(t),value=await approval();
  const result=await runAuthorityOperator(raw(value),{apply:true,confirmHuman:true,reason:'synthetic',
    openDatabase:async()=>({db:x.db,dispose:async()=>{throw Error('synthetic cleanup failure');}})});
  assert.equal(result.state,'configured');assert.equal(result.cleanup,'unconfirmed');
  assert.equal(JSON.stringify(result).includes('synthetic cleanup failure'),false);
});

test('provision operator supervisor terminates its own hung child and reports uncertainty',async t=>{
  const directory=mkdtempSync(join(tmpdir(),'synthetic-operator-hang-'));
  t.after(()=>rmSync(directory,{recursive:true,force:true}));
  const entryPath=join(directory,'hang.mjs');
  writeFileSync(entryPath,'setInterval(()=>{},1000);');
  const started=Date.now();
  const result=await superviseAuthorityOperator([],{entryPath,timeoutMs:100});
  assert.deepEqual(result,{state:'unknown',cleanup:'unconfirmed'});
  assert.ok(Date.now()-started<5000);
});

test('provision operator supervisor preserves fixed outcome metadata even when cleanup failed',async t=>{
  const directory=mkdtempSync(join(tmpdir(),'synthetic-operator-outcome-'));
  t.after(()=>rmSync(directory,{recursive:true,force:true}));
  const entryPath=join(directory,'outcome.mjs'),value=await approval();
  for(const state of ['unknown','configured']) {
    const result={state,approval_id:value.approval_id,policy_hash:value.policy_hash,impact:value.impact,
      cleanup:'unconfirmed',...(state==='configured'?{policy_revision:JSON.parse(value.env.PROVISION_POLICY).policy_revision}:{})};
    writeFileSync(entryPath,'console.log("synthetic-secret-canary");console.log('+JSON.stringify(raw(result))+');process.exitCode=1;');
    assert.equal(canonical(await superviseAuthorityOperator([],{entryPath,timeoutMs:3000})),canonical(result));
  }
});

test('provision operator CLI runs help and offline validation through a symlink',async t=>{
  const directory=mkdtempSync(join(tmpdir(),'synthetic-operator-link-'));
  t.after(()=>rmSync(directory,{recursive:true,force:true}));
  const link=join(directory,'operator.mjs'),approvalPath=join(directory,'approval.json');
  symlinkSync(fileURLToPath(new URL('../fleet/provision-operator-cli.js',import.meta.url)),link);
  const help=spawnSync(process.execPath,[link,'--help'],{encoding:'utf8',timeout:5000});
  assert.equal(help.status,0);assert.match(help.stdout,/--approval/);
  writeFileSync(approvalPath,raw(await approval()));
  const result=spawnSync(process.execPath,[link,'--approval',approvalPath],{encoding:'utf8',timeout:5000});
  assert.equal(result.status,0,result.stderr);assert.equal(JSON.parse(result.stdout).state,'validated-not-applied');
});

async function applyApproval() {
  const spki=JSON.parse(readFileSync(new URL('../contracts/releases/signature-vectors.json',import.meta.url),'utf8')).keys[0].spki;
  const env={REALM_EPOCH:'synthetic-operator-realm',CONSOLE_HOST:'console.invalid',AUDIENCE:'sdc:synthetic',
    SUPPORT_HOST:'support.invalid',SUPPORT_ENABLED:'true',RELEASE_ENABLED:'true',RELEASE_APPLY_ENABLED:'true',
    RELEASE_APPLY_POLICY:raw({schema_version:'sdc.release.apply-policy.v1',policy_revision:1,owners:[],device_registrations:[]}),
    RELEASE_APPLY_PINNED_KEYS:raw([{kid:'synthetic-apply',spki,purposes:[...APPLY_PURPOSES],not_before:0,expires_at:2**53-1}]),
    RELEASE_APPLY_SIGNING_KID:'synthetic-apply'};
  return {...await approval(),schema_version:'sdc.release.apply.authority-approval.v1',env,
    policy_hash:(await applyPolicy(env)).hash,expected_policy_revision:0,
    impact:'supersede-release-apply-authority-all-tenants'};
}
function applyConnection(t) {
  const x=connection(t);
  for(const name of ['0018_releases.sql','0019_release_apply.sql'])
    x.db.sqlite.exec(readFileSync(new URL('../fleet/migrations/'+name,import.meta.url),'utf8'));
  x.db.sqlite.exec('INSERT INTO global_request_limits VALUES(1,100000,1000000)');
  return x;
}

test('apply authority approval validates only public settings offline without connecting',async()=>{
  const value=await applyApproval();let opens=0;
  const result=await runAuthorityOperator(raw(value),{openDatabase:()=>{opens++;throw Error('must not run');}});
  assert.equal(result.state,'validated-not-applied');assert.equal(opens,0);
  assert.equal(result.impact,'supersede-release-apply-authority-all-tenants');
  assert.equal((await validateAuthorityApproval(raw(value))).policy_hash,(await applyPolicy(value.env)).hash);
});

test('apply authority approval rejects secrets, foreign schemas, invalid pins and baselines before I/O',async()=>{
  const original=await applyApproval();let opens=0;
  const changes=[v=>{v.schema_version='sdc.provision.authority-approval.v1';},
    v=>{v.env.RELEASE_APPLY_PRIVATE_KEY='synthetic-private-canary';},
    v=>{v.env.RELEASE_REGISTRATION_PINNED_KEYS='[]';},v=>{v.env.RELEASE_APPLY_ENABLED='false';},
    v=>{v.env.SUPPORT_ENABLED='false';},v=>{v.env.RELEASE_ENABLED='false';},
    v=>{v.expected_policy_revision=null;},v=>{v.expected_policy_revision='1';},
    v=>{v.expected_policy_revision=-1;},v=>{v.expected_policy_hash='0'.repeat(64);},
    v=>{v.expected_policy_revision=1;},v=>{v.policy_hash='0'.repeat(64);},
    v=>{v.impact='revoke-all-active-provision-heads';},v=>{v.env.AUDIENCE='wrong audience';},
    v=>{v.env.SUPPORT_HOST='support.invalid/path';}];
  for(const mutate of [keys=>{keys[0].spki='invalid';},keys=>{keys[0].purposes=APPLY_PURPOSES.slice(0,1);},
    keys=>{keys[0].purposes.push(keys[0].purposes[0]);},keys=>{keys[0].private_key='synthetic-private-canary';}]) {
    changes.push(async v=>{
      const keys=JSON.parse(v.env.RELEASE_APPLY_PINNED_KEYS);mutate(keys);v.env.RELEASE_APPLY_PINNED_KEYS=raw(keys);
      // Re-bind when the old helper accepts the malformed pin, so the new boundary itself is exercised.
      try {v.policy_hash=(await applyPolicy(v.env)).hash;}catch{}
    });
  }
  for(const change of changes) {
    const value=structuredClone(original);await change(value);
    await assert.rejects(runAuthorityOperator(raw(value),{apply:true,confirmHuman:true,reason:'test',
      openDatabase:()=>{opens++;throw Error('must not run');}}));
  }
  await assert.rejects(runAuthorityOperator(raw(original),{apply:true,openDatabase:()=>{opens++;}}));
  assert.equal(opens,0);
});

test('apply authority operator installs and replays through the real helper without changing provision authority',async t=>{
  const x=applyConnection(t),value=await applyApproval(),options={apply:true,confirmHuman:true,reason:'synthetic',openDatabase:x.openDatabase};
  for(let i=0;i<2;i++) {
    const result=await runAuthorityOperator(raw(value),options);
    assert.equal(result.state,'configured');assert.equal(result.cleanup,'confirmed');assert.equal(result.policy_revision,1);
  }
  assert.equal(x.opens(),2);assert.equal(x.disposals(),2);
  assert.equal(x.db.sqlite.prepare('SELECT count(*) n FROM release_apply_authority_receipts').get().n,1);
  assert.equal(x.db.sqlite.prepare('SELECT policy_hash FROM release_apply_authority').get().policy_hash,value.policy_hash);
  assert.equal(x.db.sqlite.prepare('SELECT count(*) n FROM provision_authority').get().n,0);
});

test('apply authority operator holds stale baseline and realm, and accepts only monotonic approved update',async t=>{
  const x=applyConnection(t),value=await applyApproval(),options={apply:true,confirmHuman:true,reason:'synthetic',openDatabase:x.openDatabase};
  assert.equal((await runAuthorityOperator(raw(value),options)).state,'configured');
  const previous=value.policy_hash;
  value.approval_id=crypto.randomUUID();
  assert.equal((await runAuthorityOperator(raw(value),options)).state,'unknown');
  value.env.RELEASE_APPLY_POLICY=raw({...JSON.parse(value.env.RELEASE_APPLY_POLICY),policy_revision:2});
  value.expected_policy_revision=1;value.expected_policy_hash=previous;value.policy_hash=(await applyPolicy(value.env)).hash;
  assert.equal((await runAuthorityOperator(raw(value),options)).state,'configured');
  const other=structuredClone(value);other.approval_id=crypto.randomUUID();other.env.REALM_EPOCH='different-realm';
  other.expected_policy_revision=2;other.expected_policy_hash=value.policy_hash;
  other.env.RELEASE_APPLY_POLICY=raw({...JSON.parse(other.env.RELEASE_APPLY_POLICY),policy_revision:3});
  other.policy_hash=(await applyPolicy(other.env)).hash;
  assert.equal((await runAuthorityOperator(raw(other),options)).state,'unknown');
  assert.equal(x.db.sqlite.prepare('SELECT policy_revision FROM release_apply_authority').get().policy_revision,2);
  assert.equal(x.db.sqlite.prepare('SELECT count(*) n FROM release_apply_authority_receipts').get().n,2);
});

test('apply authority operator preserves committed unknown and exact approval replay after lost ACK',async t=>{
  const x=applyConnection(t),value=await applyApproval(),options={apply:true,confirmHuman:true,reason:'synthetic',openDatabase:x.openDatabase};
  x.db.afterCommit=()=>{throw Error('synthetic-apply-ACK-loss');};
  const result=await runAuthorityOperator(raw(value),options);
  assert.equal(result.state,'unknown');assert.equal(result.approval_id,value.approval_id);assert.equal(x.opens(),1);
  assert.equal(JSON.stringify(result).includes('synthetic-apply-ACK-loss'),false);
  assert.equal((await runAuthorityOperator(raw(value),options)).state,'configured');
  assert.equal(x.db.sqlite.prepare('SELECT count(*) n FROM release_apply_authority_receipts').get().n,1);
});

test('apply authority supervisor preserves numeric revision and rejects cross-family revision confusion',async t=>{
  const directory=mkdtempSync(join(tmpdir(),'synthetic-apply-outcome-'));
  t.after(()=>rmSync(directory,{recursive:true,force:true}));
  const entryPath=join(directory,'outcome.mjs'),value=await applyApproval();
  const result={state:'configured',approval_id:value.approval_id,policy_hash:value.policy_hash,
    impact:value.impact,policy_revision:2,cleanup:'confirmed'};
  writeFileSync(entryPath,'console.log('+JSON.stringify(raw(result))+');');
  assert.equal(canonical(await superviseAuthorityOperator([],{entryPath,timeoutMs:3000})),canonical(result));
  writeFileSync(entryPath,'console.log('+JSON.stringify(raw({...result,policy_revision:crypto.randomUUID()}))+');');
  assert.deepEqual(await superviseAuthorityOperator([],{entryPath,timeoutMs:3000}),{state:'unknown',cleanup:'unconfirmed'});
});

test('apply authority approval uses the existing CLI for offline validation without a private key',async t=>{
  const directory=mkdtempSync(join(tmpdir(),'synthetic-apply-cli-'));
  t.after(()=>rmSync(directory,{recursive:true,force:true}));
  const approvalPath=join(directory,'approval.json');writeFileSync(approvalPath,raw(await applyApproval()));
  const result=spawnSync(process.execPath,[fileURLToPath(new URL('../fleet/provision-operator-cli.js',import.meta.url)),
    '--approval',approvalPath],{encoding:'utf8',timeout:5000});
  assert.equal(result.status,0,result.stderr);assert.equal(JSON.parse(result.stdout).state,'validated-not-applied');
});
