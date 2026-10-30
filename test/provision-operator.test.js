import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, symlinkSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { fleetDatabase } from './support.js';
import { provisionPolicy, canonical } from '../fleet/provision-contracts.js';
import { runAuthorityOperator, validateAuthorityApproval, authorityProxyConfig } from '../fleet/provision-operator.js';
import { superviseAuthorityOperator } from '../fleet/provision-operator-cli.js';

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
