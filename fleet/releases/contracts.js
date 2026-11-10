import { HttpError, exactFields, strictJSON, digest } from '../../src/security.js';
import { uuid } from '../crypto.js';
import { canonical } from '../support/contracts.js';

// R5a closed records and pure reducers only. Signature verification, key fingerprints, durable CAS and the product owner are outside this module.
export const RELEASE_PURPOSES=Object.freeze(['release-root','release-attestation']);
export const RELEASE_EXPECTED_FIELDS=Object.freeze(['product','trust_domain','environment','stream_id']);
export const RELEASE_PRODUCTS=Object.freeze(['hermes-mcs']);
export const RELEASE_MODES=Object.freeze(['select_below_seen','code_rollback']);
export const RELEASE_CANARY_STAGES=Object.freeze(['self_test','consented_single','customer_batch']);
// The only registered artifact: a Git bundle whose bytes are fixed by digest/size and handed to the existing Git owner after verification.
export const RELEASE_ARTIFACT=Object.freeze({format:'git-bundle-v2',object_format:'sha1'});
export const RELEASE_RECOVERY_REASONS=Object.freeze(['metadata_forward_attack','release_key_compromise']);
export const RELEASE_VERSIONS=Object.freeze({core:'sdc.release.core.v1',attestation:'sdc.release.attestation.v1',trust:'sdc.release.trust.v1',recovery:'sdc.release.recovery-checkpoint.v1',state:'sdc.release.state.v1',plan:'sdc.release.plan.v1'});
// Domain separation: identity = SHA-256(prefix + exact CJSON bytes); no two record kinds can share a hash input.
export const RELEASE_PREFIXES=Object.freeze({trust:'SDC-RELEASE-TRUST-v1\n',core:'SDC-RELEASE-CORE-v1\n',manifest:'SDC-RELEASE-MANIFEST-v1\n',plan:'SDC-RELEASE-PLAN-v1\n',precondition:'SDC-RELEASE-PRECONDITION-v1\n'});
export const RELEASE_LIMITS=Object.freeze({payload_bytes:8192,envelope_bytes:16384,root_proof_bytes:98304,root_keys:3,root_threshold:2,release_keys:3,revoked_keys:16,retired_root_keys:16,root_steps:32,spki_bytes:2048,platforms:8,accepted_schemas:16,trust_ttl_ms:365*86400000});
// Initial design ceilings for registered policy values, not measured guarantees. A Trust must carry every value; nothing falls back to these.
export const RELEASE_POLICY_CEILINGS=Object.freeze({max_attestation_ttl_ms:86400000,plan_ttl_ms:1800000,preflight_ttl_ms:300000,max_artifact_bytes:268435456,max_unpacked_bytes:1073741824,max_archive_entries:50000,download_timeout_ms:300000,max_clock_skew_ms:1000});
const POLICY=['download_origin',...Object.keys(RELEASE_POLICY_CEILINGS)];

const fail=()=>{throw new HttpError(400,'RELEASE_INVALID_CONTRACT');};
function check(ok){if(!ok)fail();}
const conflict=ok=>{if(!ok)throw new HttpError(409,'RELEASE_CONFLICT');};
const match=(v,re)=>typeof v==='string'&&re.test(v);
const hex=v=>match(v,/^[0-9a-f]{64}$/),commit=v=>match(v,/^[0-9a-f]{40}$/),token=v=>match(v,/^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/);
const slug=v=>match(v,/^[a-z0-9][a-z0-9_-]{0,63}$/),environment=v=>match(v,/^[a-z0-9_-]{1,32}$/),realm=v=>match(v,/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/);
const integer=v=>Number.isSafeInteger(v)&&v>=0&&!Object.is(v,-0),positive=v=>integer(v)&&v>0,bool=v=>typeof v==='boolean';
const fields=(v,names)=>{check(v!==null&&typeof v==='object'&&!Array.isArray(v));try{exactFields(v,names);}catch{fail();}};
const sortedUnique=(v,max,min=0,key=x=>x)=>Array.isArray(v)&&v.length>=min&&v.length<=max&&v.every((x,i)=>i===0||key(v[i-1])<key(x));
const tuple=(v,n)=>Array.isArray(v)&&v.length===n&&v.every(integer);
const encoder=new TextEncoder();
function input(value,limit=RELEASE_LIMITS.payload_bytes) {
  try {
    if(typeof value==='string'||value instanceof Uint8Array) {
      check((typeof value==='string'?encoder.encode(value).length:value.byteLength)<=limit);
      // fatal UTF-8; a leading BOM is kept by ignoreBOM and then fails strict JSON.
      const text=typeof value==='string'?value:new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(value);
      // Only plain integer literals: a fraction or exponent is another byte form of a typed number (same rule as transfer payloads).
      check(!/[0-9][.eE]/.test(text.replace(/"(?:[^"\\]|\\.)*"/g,'""')));value=strictJSON(text);
    }
    const json=canonical(value);check(encoder.encode(json).length<=limit);return strictJSON(json);
  } catch {fail();}
}
function spki(v) {
  check(match(v,/^[A-Za-z0-9_-]+$/));
  let bytes;try{bytes=atob(v.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-v.length%4)%4));}catch{fail();}
  // Only the canonical unpadded base64url form is accepted, so one key has one spelling.
  const back=btoa(bytes).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');
  check(back===v&&bytes.length>0&&bytes.length<=RELEASE_LIMITS.spki_bytes);
}
const identity=(prefix,v)=>digest(prefix+canonical(v));
export const hashReleaseTrust=v=>identity(RELEASE_PREFIXES.trust,v);
export const hashReleaseCore=v=>identity(RELEASE_PREFIXES.core,v);
export const hashReleaseManifest=v=>identity(RELEASE_PREFIXES.manifest,v);
export const hashReleasePlan=v=>identity(RELEASE_PREFIXES.plan,v);
export const hashReleasePreconditions=v=>identity(RELEASE_PREFIXES.precondition,v);
const scope=v=>{check(RELEASE_PRODUCTS.includes(v.product)&&token(v.trust_domain)&&environment(v.environment)&&token(v.stream_id));};
const sameScope=(a,b)=>RELEASE_EXPECTED_FIELDS.every(k=>a[k]===b[k]);
const point=v=>{fields(v,['code_seq','release_id']);check(positive(v.code_seq)&&hex(v.release_id));};
const times=(v,max)=>{check(integer(v.issued_at)&&integer(v.not_before)&&integer(v.expires_at)&&v.issued_at<=v.not_before&&v.not_before<v.expires_at&&v.expires_at-v.issued_at<=max);};
const window=(v,now,skew,allowExpired=false)=>{if(now===undefined)return;check(integer(now)&&v.not_before<=now+skew&&(allowExpired||now<v.expires_at));};
// Semantic validators that judge freshness never accept an omitted clock.
const current=now=>check(integer(now));
// Options objects are caller-owned too: null or a non-object is an invalid contract input, never a TypeError.
const opts=v=>{check(v===undefined||(v!==null&&typeof v==='object'&&!Array.isArray(v)));return v??{};};

function policy(v) {
  fields(v,POLICY);
  // Canonical HTTPS origin only: lowercase host, no credentials, port, path, query or fragment.
  check(match(v.download_origin,/^https:\/\/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/)&&v.download_origin.length<=261);
  for(const [k,ceiling] of Object.entries(RELEASE_POLICY_CEILINGS))check((k==='max_clock_skew_ms'?integer(v[k]):positive(v[k]))&&v[k]<=ceiling);
}
function recovery(v,trust) {
  fields(v,['schema_version','previous_epoch','new_epoch','release_id','manifest_digest','reason','affected_release_kids','preserve_bindings','preserve_successful_frontier']);
  check(v.schema_version===RELEASE_VERSIONS.recovery&&positive(v.previous_epoch)&&v.new_epoch===v.previous_epoch+1&&v.new_epoch===trust.metadata_epoch&&hex(v.release_id)&&hex(v.manifest_digest));
  check(RELEASE_RECOVERY_REASONS.includes(v.reason)&&v.preserve_bindings===true&&v.preserve_successful_frontier===true&&trust.root_version>1);
  // Within one Trust: every affected key is now revoked and not active. That they were the previous active keys is checked against the old Trust by the signature module.
  check(sortedUnique(v.affected_release_kids,RELEASE_LIMITS.release_keys,1)&&v.affected_release_kids.every(k=>hex(k)&&trust.revoked_release_kids.includes(k)&&!trust.release_keys.some(r=>r.kid===k)));
}

/** One adopted root/keyring/revocation/epoch/policy unit. Fingerprints, roles across versions and signature thresholds are checked by the signature module. */
export function validateReleaseTrust(value,options) {
  const{now,allowExpired=false}=opts(options);check(typeof allowExpired==='boolean');const v=input(value);
  fields(v,['schema_version',...RELEASE_EXPECTED_FIELDS,'root_version','previous_trust_digest','root_keys','root_threshold','release_keys','revoked_release_kids','retired_root_kids','metadata_epoch','issued_at','not_before','expires_at','policy','recovery']);
  check(v.schema_version===RELEASE_VERSIONS.trust);scope(v);
  check(positive(v.root_version)&&(v.root_version===1?v.previous_trust_digest===null:hex(v.previous_trust_digest))&&v.root_threshold===RELEASE_LIMITS.root_threshold&&positive(v.metadata_epoch));
  check(sortedUnique(v.root_keys,RELEASE_LIMITS.root_keys,RELEASE_LIMITS.root_keys,k=>k?.kid)&&sortedUnique(v.release_keys,RELEASE_LIMITS.release_keys,1,k=>k?.kid));
  for(const k of v.root_keys){fields(k,['kid','spki']);check(hex(k.kid));spki(k.spki);}
  for(const k of v.release_keys){fields(k,['kid','spki','not_before','expires_at']);check(hex(k.kid)&&integer(k.not_before)&&integer(k.expires_at)&&k.not_before<k.expires_at);spki(k.spki);}
  check(sortedUnique(v.revoked_release_kids,RELEASE_LIMITS.revoked_keys)&&v.revoked_release_kids.every(hex)&&sortedUnique(v.retired_root_kids,RELEASE_LIMITS.retired_root_keys)&&v.retired_root_kids.every(hex));
  // A kid or key spelling holds exactly one role at a time; tombstoned kids never come back.
  const kids=[...v.root_keys.map(k=>k.kid),...v.release_keys.map(k=>k.kid),...v.revoked_release_kids,...v.retired_root_kids];
  check(new Set(kids).size===kids.length&&new Set([...v.root_keys,...v.release_keys].map(k=>k.spki)).size===v.root_keys.length+v.release_keys.length);
  times(v,RELEASE_LIMITS.trust_ttl_ms);policy(v.policy);
  if(v.recovery!==null)recovery(v.recovery,v);
  window(v,now,v.policy.max_clock_skew_ms,allowExpired);
  return v;
}

function core(v,expected,p) {
  fields(v,['schema_version',...RELEASE_EXPECTED_FIELDS,'code_seq','commit','artifact','lock_sha256','platforms','minimum_updater','schema','apply','recovery']);
  check(v.schema_version===RELEASE_VERSIONS.core&&sameScope(v,expected)&&positive(v.code_seq)&&commit(v.commit)&&hex(v.lock_sha256)&&tuple(v.minimum_updater,3));
  fields(v.artifact,['format','object_format','sha256','size']);
  check(v.artifact.format===RELEASE_ARTIFACT.format&&v.artifact.object_format===RELEASE_ARTIFACT.object_format&&hex(v.artifact.sha256)&&positive(v.artifact.size)&&v.artifact.size<=p.max_artifact_bytes);
  check(sortedUnique(v.platforms,RELEASE_LIMITS.platforms,1,x=>canonical(x)));
  for(const x of v.platforms){fields(x,['os','cpu','python']);check(slug(x.os)&&slug(x.cpu)&&tuple(x.python,2)&&x.python[0]===3);}
  fields(v.schema,['accepts_installed','target','migration','rollback_requires_db_restore']);
  check(sortedUnique(v.schema.accepts_installed,RELEASE_LIMITS.accepted_schemas,1)&&v.schema.accepts_installed.every(positive)&&positive(v.schema.target)&&['none','forward_only'].includes(v.schema.migration)&&bool(v.schema.rollback_requires_db_restore));
  check(v.schema.migration==='forward_only'||v.schema.accepts_installed.includes(v.schema.target));
  fields(v.apply,['quiesce_required','restart_required']);check(bool(v.apply.quiesce_required)&&bool(v.apply.restart_required));
  fields(v.recovery,['code_rollback','db_recovery']);check(['previous_release','not_supported'].includes(v.recovery.code_rollback)&&v.recovery.db_recovery==='separate_approval');
}
/** Standalone Core shape/scope/artifact-bound check for v3 publication finalize. Trust freshness/signature stay with the attestation path. */
export function validateReleaseCore(value,options) {
  const{expected,policy:p}=opts(options);check(expected&&p);const v=input(value);
  core(v,expected,p);return v;
}
/** Freshness wrapper around one immutable Core. release_id must equal the Core hash, so a tag or name can never identify a release. */
export async function validateReleaseAttestation(value,options) {
  const{now,trust}=opts(options);current(now);const t=validateReleaseTrust(trust,{now}),v=input(value),p=t.policy;
  fields(v,['schema_version',...RELEASE_EXPECTED_FIELDS,'metadata_epoch','core','release_id','issued_at','not_before','expires_at']);
  check(v.schema_version===RELEASE_VERSIONS.attestation&&sameScope(v,t)&&v.metadata_epoch===t.metadata_epoch&&hex(v.release_id));
  times(v,p.max_attestation_ttl_ms);core(v.core,v,p);
  check(v.release_id===await hashReleaseCore(v.core));
  window(v,now,p.max_clock_skew_ms);
  return v;
}

const STATE_POINTS=['highest_seen','installed','highest_installed'];
const samePointConflict=(p,seq,id)=>conflict(!p||p.code_seq!==seq||p.release_id===id);
/** T/R/H/I/F/J. H/I/F are null only when genuinely absent; missing history is never filled with 0 or 1. */
export function validateReleaseState(value) {
  const v=input(value);
  fields(v,['schema_version',...RELEASE_EXPECTED_FIELDS,'tenant','installation','device_id','realm_epoch','trust_digest','root_version','metadata_epoch',...STATE_POINTS,'unresolved']);
  check(v.schema_version===RELEASE_VERSIONS.state);scope(v);
  check(slug(v.tenant)&&slug(v.installation)&&uuid(v.device_id)&&realm(v.realm_epoch)&&hex(v.trust_digest)&&positive(v.root_version)&&positive(v.metadata_epoch));
  for(const k of STATE_POINTS)if(v[k]!==null)point(v[k]);
  if(v.unresolved!==null){fields(v.unresolved,['operation_id','plan_sha256','phase']);check(uuid(v.unresolved.operation_id)&&hex(v.unresolved.plan_sha256)&&['started','unknown'].includes(v.unresolved.phase));}
  // F never trails I. H is the current epoch's view, so after a recovery checkpoint it may sit below the historical F or be null.
  if(v.installed&&v.highest_installed)check(v.highest_installed.code_seq>=v.installed.code_seq);
  if(v.installed&&!v.highest_installed)fail();
  // One sequence is one release everywhere: equal sequences must carry the same identity.
  for(const a of STATE_POINTS)for(const b of STATE_POINTS)if(a<b&&v[a]&&v[b])samePointConflict(v[a],v[b].code_seq,v[b].release_id);
  return v;
}
/**
 * Pure observation reducer: after authentication, current epoch, scope, schema and freshness, and before any compatibility preflight,
 * raise H and emit the binding to persist. existingBinding is the caller's independently read row for this exact sequence (null if none);
 * the full history stays in storage and is never truncated here. Persistence and CAS belong to the next stage.
 */
export async function observeRelease(state,attestation,options) {
  const{trust,existingBinding,now}=opts(options);
  // Every caller-owned value is copied before the first await, so later mutation cannot change what is judged.
  current(now);check(existingBinding!==undefined);
  const s=validateReleaseState(state),t=validateReleaseTrust(trust,{now}),binding=existingBinding===null?null:input(existingBinding),pending=validateReleaseAttestation(attestation,{now,trust:t});
  const a=await pending;
  check(sameScope(s,a)&&s.trust_digest===await hashReleaseTrust(t)&&s.root_version===t.root_version&&s.metadata_epoch===t.metadata_epoch);
  const seq=a.core.code_seq;
  if(binding!==null){fields(binding,['stream_id','code_seq','release_id']);check(binding.stream_id===a.stream_id&&binding.code_seq===seq&&hex(binding.release_id));conflict(binding.release_id===a.release_id);}
  for(const k of STATE_POINTS)samePointConflict(s[k],seq,a.release_id);
  const raised=s.highest_seen===null||seq>s.highest_seen.code_seq;
  return {state:raised?{...s,highest_seen:{code_seq:seq,release_id:a.release_id}}:s,binding:{stream_id:a.stream_id,code_seq:seq,release_id:a.release_id},binding_new:binding===null,highest_seen_raised:raised,manifest_digest:await hashReleaseManifest(a)};
}
/** Exception modes come from durable H and F, never from a manifest. */
export function deriveReleaseModes(targetSeq,state) {
  check(positive(targetSeq)&&state!==null&&typeof state==='object'&&!Array.isArray(state));const modes=[];
  if(state.highest_seen&&targetSeq<state.highest_seen.code_seq)modes.push('select_below_seen');
  if(state.highest_installed&&targetSeq<state.highest_installed.code_seq)modes.push('code_rollback');
  return modes;
}

const PRECONDITIONS=['current_commit','hand_edited','installed_lock_sha256','free_bytes','platform','updater','installed_schema','backup_verified','backup_sha256','observed_at'];
const PLAN=['schema_version','plan_id',...RELEASE_EXPECTED_FIELDS,'tenant','installation','device_id','realm_epoch','trust_digest','root_version','metadata_epoch',...STATE_POINTS,'release_id','manifest_digest','target_code_seq','preconditions','precondition_sha256','window','canary_stage','modes','issued_at','expires_at'];
/** Read-only plan bound to scope, realm, Trust, H/I/F, the exact manifest and every precondition. Success never authorizes R5b approval, grant or owner effects. */
export async function validateReleasePlan(value,options) {
  const{trust,attestation,state,now}=opts(options);current(now);const t=validateReleaseTrust(trust,{now}),s=validateReleaseState(state),v=input(value),p=t.policy,pending=validateReleaseAttestation(attestation,{now,trust:t});
  const a=await pending;
  fields(v,PLAN);
  check(v.schema_version===RELEASE_VERSIONS.plan&&uuid(v.plan_id)&&sameScope(v,a)&&sameScope(s,a));
  for(const k of ['tenant','installation','device_id','realm_epoch','trust_digest','root_version','metadata_epoch'])check(v[k]===s[k]);
  for(const k of STATE_POINTS)check(canonical(v[k])===canonical(s[k]));
  check(v.trust_digest===await hashReleaseTrust(t)&&v.root_version===t.root_version&&v.metadata_epoch===a.metadata_epoch);
  check(v.release_id===a.release_id&&v.manifest_digest===await hashReleaseManifest(a)&&v.target_code_seq===a.core.code_seq);
  for(const k of STATE_POINTS)samePointConflict(s[k],v.target_code_seq,v.release_id);
  const c=v.preconditions;fields(c,PRECONDITIONS);
  check(commit(c.current_commit)&&bool(c.hand_edited)&&hex(c.installed_lock_sha256)&&integer(c.free_bytes)&&tuple(c.updater,3)&&positive(c.installed_schema)&&bool(c.backup_verified)&&hex(c.backup_sha256)&&integer(c.observed_at));
  fields(c.platform,['os','cpu','python']);check(slug(c.platform.os)&&slug(c.platform.cpu)&&tuple(c.platform.python,2));
  check(v.precondition_sha256===await hashReleasePreconditions(c));
  fields(v.window,['starts_at','ends_at']);check(integer(v.window.starts_at)&&v.window.starts_at<v.window.ends_at&&integer(v.window.ends_at));
  check(RELEASE_CANARY_STAGES.includes(v.canary_stage)&&canonical(v.modes)===canonical(deriveReleaseModes(v.target_code_seq,s)));
  check(integer(v.issued_at)&&v.issued_at<v.expires_at&&v.expires_at-v.issued_at<=p.plan_ttl_ms&&c.observed_at<=v.issued_at&&v.issued_at-c.observed_at<=p.preflight_ttl_ms);
  // A plan never outlives the signed records it binds, so PLAN_EXPIRED also covers an expired Attestation or Trust.
  check(v.expires_at<=a.expires_at&&v.expires_at<=t.expires_at);
  check(v.issued_at<=now+p.max_clock_skew_ms);
  return v;
}
const lessThan=(a,b)=>{for(let i=0;i<a.length;i++)if(a[i]!==b[i])return a[i]<b[i];return false;};
/** Facts that block starting a valid plan now. A plan with blockers is still a correct read-only record; an empty list is not a start authorization. */
export function releasePlanBlockers(plan,attestation,trust,state,options) {
  const{now}=opts(options);current(now);
  // Blockers are defined only for records that already passed their validators; any other shape is an invalid contract input.
  try {
    const c=attestation.core,x=plan.preconditions,p=trust.policy,blockers=[];
    // Unknown history holds: no initial baseline, or a target not yet durably observed as H in this epoch.
    if(state.installed===null||state.highest_installed===null)blockers.push('BASELINE_MISSING');
    if(state.highest_seen===null||state.highest_seen.code_seq<plan.target_code_seq)blockers.push('TARGET_NOT_OBSERVED');
    if(state.installed&&state.installed.release_id===plan.release_id)blockers.push('ALREADY_INSTALLED');
    if(now<plan.window.starts_at||now>=plan.window.ends_at)blockers.push('OUTSIDE_WINDOW');
    if(now>=plan.expires_at)blockers.push('PLAN_EXPIRED');
    if(now-x.observed_at>p.preflight_ttl_ms)blockers.push('PREFLIGHT_STALE');
    if(x.hand_edited)blockers.push('HAND_EDITED');
    if(!x.backup_verified)blockers.push('BACKUP_UNVERIFIED');
    // Room for the archive plus its registered unpacked ceiling; the real footprint is the product owner's check.
    if(x.free_bytes<c.artifact.size+trust.policy.max_unpacked_bytes)blockers.push('INSUFFICIENT_SPACE');
    if(!c.platforms.some(p=>canonical(p)===canonical(x.platform)))blockers.push('UNSUPPORTED_PLATFORM');
    if(lessThan(x.updater,c.minimum_updater))blockers.push('UPDATER_TOO_OLD');
    if(!c.schema.accepts_installed.includes(x.installed_schema))blockers.push('SCHEMA_INCOMPATIBLE');
    if(state.unresolved!==null)blockers.push('UNRESOLVED_OPERATION');
    if(plan.modes.length)blockers.push('EXCEPTION_APPROVAL_REQUIRED');
    return blockers;
  } catch(e) {if(e instanceof TypeError)fail();throw e;}
}
