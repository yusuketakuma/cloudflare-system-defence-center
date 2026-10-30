import { readFile, open, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { HttpError, strictJSON, exactFields } from '../src/security.js';
import { uuid } from './crypto.js';
import { provisionPolicy, provisionHash } from './provision-contracts.js';
import { configureProvisionAuthority } from './provision.js';
import { FleetRepository } from './repository.js';

const WRANGLER_VERSION='4.151.3';
const fail=()=>{throw new HttpError(400,'INVALID_OPERATOR_APPROVAL');};
const check=ok=>{if(!ok)fail();};

export async function validateAuthorityApproval(raw) {
  check(typeof raw==='string'&&Buffer.byteLength(raw)<=32768);
  const value=strictJSON(raw);
  exactFields(value,['schema_version','target','env','policy_hash','expected_policy_hash','expected_policy_revision','approval_id','impact']);
  check(value.schema_version==='sdc.provision.authority-approval.v1'&&uuid(value.approval_id)
    &&value.impact==='revoke-all-active-provision-heads');
  exactFields(value.target,['account_id','database_id','database_name']);
  check(typeof value.target.account_id==='string'&&/^[0-9a-f]{32}$/.test(value.target.account_id)
    &&uuid(value.target.database_id)&&typeof value.target.database_name==='string'
    &&/^[a-zA-Z0-9_-]{1,64}$/.test(value.target.database_name));
  exactFields(value.env,['ENVIRONMENT','REALM_EPOCH','CONSOLE_HOST','PROVISION_ENABLED','PROVISION_POLICY']);
  check(typeof value.env.ENVIRONMENT==='string'&&/^[a-z0-9_-]{1,32}$/.test(value.env.ENVIRONMENT)
    &&typeof value.env.REALM_EPOCH==='string'&&/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/.test(value.env.REALM_EPOCH)
    &&value.env.PROVISION_ENABLED==='true'&&typeof value.env.CONSOLE_HOST==='string');
  check(value.expected_policy_hash===null?value.expected_policy_revision===null:
    provisionHash(value.expected_policy_hash)&&uuid(value.expected_policy_revision));
  const policy=await provisionPolicy(value.env);
  check(value.policy_hash===policy.hash);
  return value;
}

function within(promise,milliseconds) {
  let timer;
  return Promise.race([promise,new Promise((_,reject)=>{
    timer=setTimeout(()=>reject(new Error('OPERATOR_TIMEOUT')),Math.max(1,milliseconds));
  })]).finally(()=>clearTimeout(timer));
}

export function authorityProxyConfig(target) {
  return {name:'csdc-provision-operator',account_id:target.account_id,
    compatibility_date:'2026-10-22',workers_dev:false,preview_urls:false,
    d1_databases:[{binding:'FLEET_DB',database_id:target.database_id,database_name:target.database_name,remote:true}]};
}

// Only explicit apply loads Wrangler. No running Worker config or .dev.vars is reused.
async function openRemoteDatabase(target) {
  const prefix=resolve(dirname(process.execPath),'../lib/node_modules/wrangler');
  const manifest=JSON.parse(await readFile(join(prefix,'package.json'),'utf8'));
  if(manifest.name!=='wrangler'||manifest.version!==WRANGLER_VERSION)throw new Error('WRANGLER_VERSION_UNAVAILABLE');
  const {getPlatformProxy}=await import(pathToFileURL(join(prefix,'wrangler-dist/cli.js')).href);
  const directory=await mkdtemp(join(tmpdir(),'csdc-provision-operator-'));
  const configPath=join(directory,'wrangler.json');
  const cleanup=()=>rm(directory,{recursive:true,force:true});
  let proxy;
  try {
    await writeFile(configPath,JSON.stringify(authorityProxyConfig(target)),{mode:0o600});
    const starting=getPlatformProxy({configPath,persist:false,envFiles:[]});
    try {proxy=await within(starting,60000);}
    catch(error) {
      // A late startup still owns its proxy; do not start a second one or remove its config early.
      void starting.then(async late=>{await late.dispose();await cleanup();},cleanup).catch(()=>{});
      throw error;
    }
    return {db:proxy.env.FLEET_DB,dispose:async()=>{await proxy.dispose();await cleanup();}};
  } catch(error) {
    if(proxy)await proxy.dispose();
    // Startup timeout owns delayed cleanup above; other failures have no proxy using this file.
    if(error?.message!=='OPERATOR_TIMEOUT')await cleanup();
    throw error;
  }
}

function boundedDatabase(db,end) {
  const call=(fn)=>{
    if(Date.now()>=end)throw new Error('OPERATOR_TIMEOUT');
    return within(Promise.resolve().then(()=>{
      if(Date.now()>=end)throw new Error('OPERATOR_TIMEOUT');
      return fn();
    }),end-Date.now());
  };
  const statement=s=>({bind:(...args)=>statement(s.bind(...args)),
    first:()=>call(()=>s.first()),all:()=>call(()=>s.all()),run:()=>call(()=>s.run()),native:s});
  return {prepare:sql=>{
    if(Date.now()>=end)throw new Error('OPERATOR_TIMEOUT');
    return statement(db.prepare(sql));
  },batch:statements=>call(()=>db.batch(statements.map(s=>s.native)))};
}

export async function runAuthorityOperator(raw,{apply=false,confirmHuman=false,reason,openDatabase=openRemoteDatabase}={}) {
  const approval=await validateAuthorityApproval(raw);
  const metadata={approval_id:approval.approval_id,policy_hash:approval.policy_hash,impact:approval.impact};
  if(!apply)return {state:'validated-not-applied',...metadata};
  check(confirmHuman===true&&typeof reason==='string'&&/^[a-zA-Z0-9_-]{3,80}$/.test(reason));
  let connection,result={state:'unknown',...metadata},cleanup='unconfirmed';
  const end=Date.now()+120000;
  try {
    connection=await openDatabase(approval.target);
    const repo=new FleetRepository(boundedDatabase(connection.db,end));
    const value=await configureProvisionAuthority(approval.env,repo,{
      approval_id:approval.approval_id,expected_policy_hash:approval.expected_policy_hash,
      expected_policy_revision:approval.expected_policy_revision});
    result={state:'configured',...metadata,policy_revision:value.policy_revision};
  } catch {
    // A lost response may follow a committed batch. Keep the approval ID, never retry automatically.
  } finally {
    if(connection) {
      cleanup='unconfirmed';
      try {await within(Promise.resolve().then(()=>connection.dispose()),15000);cleanup='confirmed';}catch{}
    }
  }
  return {...result,cleanup};
}

export async function authorityOperatorMain(args) {
  if(args.length===0||args.length===1&&args[0]==='--help') {
    console.log('node fleet/provision-operator-cli.js --approval PUBLIC_JSON [--apply --confirm-human --reason APPROVAL_REF]');
    return 0;
  }
  try {
    check(args[0]==='--approval'&&typeof args[1]==='string');
    const apply=args.length===6&&args[2]==='--apply'&&args[3]==='--confirm-human'&&args[4]==='--reason';
    check(args.length===2||apply);
    const file=await open(args[1],'r');let raw;
    try {
      check((await file.stat()).isFile());
      const buffer=Buffer.alloc(32769),{bytesRead}=await file.read(buffer,0,buffer.length,0);
      check(bytesRead<=32768);raw=buffer.subarray(0,bytesRead).toString('utf8');
    } finally {await file.close();}
    const result=await runAuthorityOperator(raw,{apply,confirmHuman:apply,reason:args[5]});
    console.log(JSON.stringify(result));
    return result.state==='validated-not-applied'||result.state==='configured'&&result.cleanup==='confirmed'?0:1;
  } catch {
    console.error('PROVISION_OPERATOR_UNAVAILABLE');return 1;
  }
}

