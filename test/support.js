import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { digest, hmac, normalizeIP, v1Canonical } from '../src/security.js';

globalThis.fetch = async () => { throw new Error('TEST_NETWORK_FORBIDDEN'); };
export const NOW = 1792663200000;
export const KEY = 'a1'.repeat(32); // Synthetic test credential, never a deployed key.
export const ENV = { MODE: 'enforce', WRITES_ACCEPTED: 'true' };

export class D1 {
  constructor({ safety = true, fleet = false } = {}) {
    this.sqlite = new DatabaseSync(':memory:');
    if (fleet) {
      this.clock=()=>NOW;
      this.sqlite.function('unixepoch',()=>Math.floor(this.clock()/1000));
      this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0001_fleet.sql', import.meta.url), 'utf8'));
      this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0002_request_limits.sql', import.meta.url), 'utf8'));
      this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0003_observation_axes.sql', import.meta.url), 'utf8'));
      this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0004_inventory.sql', import.meta.url), 'utf8'));
      this.sqlite.exec('BEGIN');
      try {
        this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0005_tenancy.sql', import.meta.url), 'utf8'));
        this.sqlite.exec('COMMIT');
      } catch(error) { this.sqlite.exec('ROLLBACK');throw error; }
      this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0006_lifecycle.sql', import.meta.url), 'utf8'));
      this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0007_notifications.sql', import.meta.url), 'utf8'));
      this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0008_support_cases.sql', import.meta.url), 'utf8'));
      this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0009_support_operations.sql', import.meta.url), 'utf8'));
      this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0010_support_previews.sql', import.meta.url), 'utf8'));
      this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0011_support_local_consents.sql', import.meta.url), 'utf8'));
      this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0013_support_restarts.sql', import.meta.url), 'utf8'));
      this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0014_provision.sql', import.meta.url), 'utf8'));
      this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0015_diagnostic_events.sql', import.meta.url), 'utf8'));
      this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0016_support_transfers.sql', import.meta.url), 'utf8'));
      this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0017_support_configurations.sql', import.meta.url), 'utf8'));
      this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0034_devices_active_per_installation.sql', import.meta.url), 'utf8'));
      this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0035_device_telemetry.sql', import.meta.url), 'utf8'));
      this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0037_support_operations_integrity.sql', import.meta.url), 'utf8'));
      this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0038_audit_beacon.sql', import.meta.url), 'utf8'));
    this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0039_support_direct_access.sql', import.meta.url), 'utf8'));
    this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0040_contact_gaps.sql', import.meta.url), 'utf8'));
    this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0041_fleet_health_permission.sql', import.meta.url), 'utf8'));
    this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0042_device_telemetry_metrics.sql', import.meta.url), 'utf8'));
    this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0043_provision_auto_profile.sql', import.meta.url), 'utf8'));
    this.sqlite.exec(readFileSync(new URL('../fleet/migrations/0044_tenancy_admin_requests.sql', import.meta.url), 'utf8'));
    }
    else {
      this.sqlite.exec(readFileSync(new URL('../migrations/0001_baseline.sql', import.meta.url), 'utf8'));
      if (safety) this.migrate();
    }
  }
  migrate() {
    this.sqlite.exec(readFileSync(new URL('../migrations/0002_safety.sql', import.meta.url), 'utf8'));
    this.sqlite.exec(readFileSync(new URL('../migrations/0003_reconciliation_proofs.sql', import.meta.url), 'utf8'));
    this.sqlite.exec(readFileSync(new URL('../migrations/0004_outbox_evaluated.sql', import.meta.url), 'utf8'));
    this.sqlite.exec(readFileSync(new URL('../migrations/0005_add_intent_inflight.sql', import.meta.url), 'utf8'));
    this.sqlite.exec(readFileSync(new URL('../migrations/0006_r7_asset_scope.sql', import.meta.url), 'utf8'));
    this.sqlite.exec(readFileSync(new URL('../migrations/0007_restore_add_intent_unique.sql', import.meta.url), 'utf8'));
  }
  prepare(sql) { return new Statement(this, sql, []); }
  async batch(statements) {
    if (this.beforeBatch) { const hook = this.beforeBatch; this.beforeBatch = null; await hook(statements); }
    this.sqlite.exec('BEGIN IMMEDIATE');
    let results;
    try {
      results = statements.map(stmt => stmt.execute());
      this.sqlite.exec('COMMIT');
    } catch (error) { this.sqlite.exec('ROLLBACK'); throw error; }
    if (this.afterCommit) { const hook = this.afterCommit; this.afterCommit = null; await hook(statements); }
    return results;
  }
  close() { this.sqlite.close(); }
}

class Statement {
  constructor(db, sql, args) { this.db = db; this.sql = sql; this.args = args; }
  bind(...args) { return new Statement(this.db, this.sql, args); }
  execute() {
    if (this.db.failSQL && this.db.failSQL.test(this.sql)) { this.db.failSQL = null; throw new Error('SYNTHETIC_DB_FAILURE'); }
    const stmt = this.db.sqlite.prepare(this.sql);
    if (/^\s*(SELECT|PRAGMA)/i.test(this.sql)) return { success: true, results: stmt.all(...this.args), meta: { changes: 0 } };
    return { success: true, results: [], meta: { changes: Number(stmt.run(...this.args).changes) } };
  }
  async first() { return this.execute().results[0] ?? null; }
  async all() { return this.execute(); }
  async run() { return this.execute(); }
}

export function database() {
  const db = new D1();
  db.sqlite.exec(`UPDATE safety_policy SET mode='enforce';
    INSERT INTO source_permissions VALUES('test_source','account_one','list_one',1);`);
  return db;
}

export class Provider {
  constructor() {
    this.items = []; this.operations = new Map(); this.adds = []; this.removes = []; this.complete = true;
    this.capabilities = { exclusiveWriter: true, authoritativeAbsence: true, stableItemIds: true };
  }
  async find(account, list, ip) {
    if (this.beforeFind) { const hook = this.beforeFind; this.beforeFind = null; await hook(); }
    return { complete: this.complete, authoritative: this.capabilities.authoritativeAbsence,
      items: this.items.filter(item => normalizeIP(item.ip) === normalizeIP(ip)).map(item => ({ ...item })) };
  }
  async add(account, list, ip, comment) {
    this.adds.push({ account, list, ip, comment });
    const operation = 'add_' + this.adds.length;
    const item = { id: 'item_' + this.adds.length, ip, comment };
    if (this.delayAdd) this.pendingItem = item; else this.items.push(item);
    this.operations.set(operation, this.delayAdd ? 'pending' : 'completed');
    if (this.loseAddResponse) throw new Error('SYNTHETIC_RESPONSE_LOSS');
    return this.missingReceipt ? null : operation;
  }
  settleAdd() { if (this.pendingItem) { this.items.push(this.pendingItem); this.pendingItem = null; } this.operations.set('add_1', 'completed'); }
  async remove(account, list, itemId) {
    this.removes.push({ account, list, itemId });
    this.items = this.items.filter(item => item.id !== itemId);
    const operation = 'delete_' + this.removes.length;
    this.operations.set(operation, 'completed');
    if (this.loseDeleteResponse) throw new Error('SYNTHETIC_RESPONSE_LOSS');
    return operation;
  }
  async operation(_account, operationId) { return this.operations.get(operationId) ?? 'pending'; }
}

export function event(overrides = {}) {
  return { event_id: 'synthetic_event_1', kind: 'auth_failure', ip: '192.0.2.1', subject_hash: 'b2'.repeat(32), ...overrides };
}

export async function signedRequest(body = event(), { now = Date.now(), nonce = crypto.randomUUID().replaceAll('-', ''), key = KEY, source = 'test_source', raw } = {}) {
  const payload = raw ?? JSON.stringify(body);
  const time = String(Math.floor(now / 1000));
  const hash = await digest(new TextEncoder().encode(payload));
  return new Request('https://test.invalid/v1/events', { method: 'POST', body: payload, headers: {
    'content-type': 'application/json', 'x-cfad-source': source,
    'x-cfad-time': time, 'x-cfad-nonce': nonce,
    'x-cfad-signature': await hmac(key, v1Canonical(source, time, nonce, hash)),
  } });
}

export const leaseRow = (db, leaseId) => db.prepare('SELECT * FROM leases WHERE lease_id=?').bind(leaseId).first();
export const receipts = async (db, leaseId) => (await db.prepare('SELECT * FROM mutation_receipts WHERE lease_id=? ORDER BY rowid').bind(leaseId).all()).results;

// All Fleet identities, keys and endpoints below are synthetic fixtures.
export function fleetDatabase() {
  const db=new D1({fleet:true});
  db.sqlite.exec("INSERT INTO tenants VALUES('self'); INSERT INTO installations VALUES('self','self','synthetic','Synthetic self'); INSERT INTO admin_memberships VALUES('self','https://synthetic.cloudflareaccess.com','synthetic-owner','operator_owner',1); INSERT INTO request_limits VALUES('self',1000,1000,10000)");
  return db;
}
export const fleetEnv=db=>({FLEET_DB:db,ENVIRONMENT:'synthetic',AUDIENCE:'sdc:synthetic',INGEST_HOST:'ingest.invalid',CONSOLE_HOST:'console.invalid',FLEET_KEK:'c3'.repeat(32),KEK_ID:'synthetic-1',CSRF_SECRET:'d4'.repeat(32),ACCESS_ISSUER:'https://synthetic.cloudflareaccess.com',ACCESS_AUDIENCE:'synthetic-app'});
export const fleetHeartbeat=(overrides={})=>({schema_version:'sdc.heartbeat.v1',event_id:crypto.randomUUID(),sequence:1,observed_at:new Date(NOW).toISOString().replace('.000Z','Z'),connector_version:'0.1.0',installed:{mcs_commit:'a'.repeat(40),python_version:'3.14.0',macos_version:'26.0'},runtime:{mode:'standalone',mcs_process:'running',loaded_commit:null},clock_status:'ok',dropped_events:0,...overrides});
export async function fleetRequest(path,body,identity,{now=NOW,nonce=crypto.randomUUID().replaceAll('-',''),key=KEY,raw,audience='sdc:synthetic',host='ingest.invalid'}={}) {
  const payload=raw??JSON.stringify(body),time=String(Math.floor(now/1000));
  const headers={'content-type':'application/json'};
  if(identity){
    const {canonical}=await import('../fleet/crypto.js');
    Object.assign(headers,{'x-sdc-device':identity.device_id,'x-sdc-key-id':identity.key_id,'x-sdc-time':time,'x-sdc-nonce':nonce,'x-sdc-signature':await hmac(key,canonical(audience,path,identity.device_id,identity.key_id,time,nonce,await digest(payload)))});
  }
  return new Request('https://'+host+path,{method:'POST',headers,body:payload});
}
export async function accessFixture(env,now=NOW) {
  const pair=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);
  const pub=await crypto.subtle.exportKey('jwk',pair.publicKey);pub.kid='synthetic-kid';pub.alg='RS256';
  const base64=value=>btoa(String.fromCharCode(...new TextEncoder().encode(JSON.stringify(value)))).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');
  const token=async (changes={},header={})=>{
    const text=base64({alg:'RS256',kid:pub.kid,...header})+'.'+base64({iss:env.ACCESS_ISSUER,sub:'synthetic-owner',aud:[env.ACCESS_AUDIENCE],exp:Math.floor(now/1000)+3600,nbf:Math.floor(now/1000)-1,...changes});
    const sig=await crypto.subtle.sign('RSASSA-PKCS1-v1_5',pair.privateKey,new TextEncoder().encode(text));
    return text+'.'+btoa(String.fromCharCode(...new Uint8Array(sig))).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');
  };
  const fetcher=async url=>{if(url!==env.ACCESS_ISSUER+'/cdn-cgi/access/certs')throw new Error('UNEXPECTED_URL');return Response.json({keys:[pub]});};
  const jwt=await token();
  return {token,fetcher,jwt};
}
