import { reportPlatformFailure } from '../diagnostics/platform-logs.js';
import { HttpError, readJSON, strictJSON, exactFields } from '../../src/security.js';
import { FleetRepository } from '../repository.js';
import { boundary, scope as envScope, response, verifyDevice } from '../crypto.js';
import { resolveDeviceScope } from '../tenancy.js';
import { packed, all, deviceAuth } from '../diagnostics/shared.js';
import { canonical, actorRef } from '../support/contracts.js';
import { RELEASE_EXPECTED_FIELDS, RELEASE_LIMITS, validateReleaseTrust, hashReleaseTrust, hashReleaseManifest } from './contracts.js';
import { verifyReleaseBootstrap, verifyReleaseRootChain, verifyReleaseAttestation } from './signatures.js';
import { readCurrent, readVersion, readBinding, readAttestation, summary, currentIs, freshUntil, trustSteps, attestationWrites, bindingFree, selectCurrent, selectionIs } from './state.js';

// R5a central: verify-then-store signed release metadata and serve it read-only. No signing, artifact, approval or apply path.
export const RELEASE_ADMIN_MAX_BODY=RELEASE_LIMITS.root_steps*RELEASE_LIMITS.root_proof_bytes+2048;
/**
 * readJSON's contract (media type, identity encoding, streamed cap with cancel, fatal UTF-8, strictJSON depth/duplicates)
 * with the release root-chain cap. The shared reader in src/security.js is a frozen authentication wire source and keeps 16 KiB.
 */
export async function readReleaseJSON(request) {
  if(!/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(request.headers.get('content-type')??''))throw new HttpError(415,'UNSUPPORTED_MEDIA');
  if(!['identity',null].includes(request.headers.get('content-encoding')))throw new HttpError(415,'UNSUPPORTED_ENCODING');
  if(!request.body)throw new HttpError(400,'EMPTY_BODY');
  const reader=request.body.getReader(),chunks=[];let length=0;
  try {
    for(;;) {
      const {value,done}=await reader.read();if(done)break;
      length+=value.byteLength;
      if(length>RELEASE_ADMIN_MAX_BODY){reader.cancel().catch(()=>{});throw new HttpError(413,'BODY_TOO_LARGE');}
      chunks.push(value);
    }
  } finally {reader.releaseLock();}
  const raw=new Uint8Array(length);let offset=0;for(const c of chunks){raw.set(c,offset);offset+=c.length;}
  let text;try{text=new TextDecoder('utf-8',{fatal:true}).decode(raw);}catch{throw new HttpError(400,'INVALID_UTF8');}
  return {raw,body:strictJSON(text)};
}
const deny=()=>{throw new HttpError(403,'RELEASE_SCOPE_DENIED');};
const invalid=ok=>{if(!ok)throw new HttpError(400,'RELEASE_INVALID_CONTRACT');};
const conflict=()=>{throw new HttpError(409,'RELEASE_CONFLICT');};
const fields=(v,names)=>{invalid(v!==null&&typeof v==='object'&&!Array.isArray(v));try{exactFields(v,names);}catch{invalid(false);}};

function enabled(env) {if(env.RELEASE_ENABLED!=='true'||typeof env.REALM_EPOCH!=='string')deny();}
/** Registered stream = one fixed anchor of the authentic deployment configuration; requests never supply the expected digest. */
function anchor(env,requested) {
  let anchors;
  try{anchors=strictJSON(env.RELEASE_TRUST_ANCHORS??'');}catch{deny();}
  if(!Array.isArray(anchors)||anchors.length>8)deny();
  fields(requested,RELEASE_EXPECTED_FIELDS);
  for(const a of anchors) {
    if(a===null||typeof a!=='object'||Array.isArray(a))deny();
    try{exactFields(a,[...RELEASE_EXPECTED_FIELDS,'trust_sha256']);}catch{deny();}
    if(a.environment===env.ENVIRONMENT&&RELEASE_EXPECTED_FIELDS.every(k=>a[k]===requested[k])&&/^[0-9a-f]{64}$/.test(a.trust_sha256))
      return {scope:Object.fromEntries(RELEASE_EXPECTED_FIELDS.map(k=>[k,a[k]])),digest:a.trust_sha256};
  }
  deny();
}
function decodeProofTrust(proof) {
  invalid(Array.isArray(proof)&&proof.length>0&&typeof proof[0]?.payload==='string'&&proof.every(e=>e?.payload===proof[0].payload));
  let text;
  try{text=new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(atob(proof[0].payload.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-proof[0].payload.length%4)%4)),c=>c.charCodeAt(0)));}catch{invalid(false);}
  try{return validateReleaseTrust(text,{allowExpired:true});}catch{invalid(false);}
}
// A proof may exceed the 16 KiB single-value canonical bound, so it is the canonical join of its bounded envelopes.
const proofJSON=proof=>{invalid(Array.isArray(proof));try{return '['+proof.map(canonical).join(',')+']';}catch{invalid(false);}};
async function step(proof) {const value=decodeProofTrust(proof);return {value,digest:await hashReleaseTrust(value),trust:canonical(value),proof:proofJSON(proof)};}

async function commit(repo,id,now,code,guard,writes,{admin,auth,audit}) {
  const g=packed(guard);
  return repo.commit(repo.scopeTenant,id,now,code,g.sql,g.args,writes,admin?{admin,globalOnly:true,audit}:{auth,metered:true});
}
// Every answer, replay included, passes the same current admission and freshness CAS; a lost race is re-read, never trusted.
async function guarded(fn,retry) {
  try{return await fn();}catch(error){if(!(error instanceof HttpError&&error.status===409&&error.code==='STATE_CONFLICT'))throw error;return retry();}
}
const view=(scope,head,code)=>({code,scope,root_version:head.root_version,trust_digest:head.trust_digest,metadata_epoch:head.metadata_epoch});

async function adoptTrust(body,env,s,repo,admin,id,now) {
  fields(body,['scope','proofs']);const {scope,digest:bootstrap}=anchor(env,body.scope);
  invalid(Array.isArray(body.proofs)&&body.proofs.length>=1&&body.proofs.length<=RELEASE_LIMITS.root_steps);
  for(const p of body.proofs)invalid(proofJSON(p).length<=RELEASE_LIMITS.root_proof_bytes);
  const current=await readCurrent(repo.db,scope);
  // Known prefix: matched to the immutable stored digest and dropped; an unconfirmed older Trust is never used as trusted.
  let i=0;
  if(current)for(;i<body.proofs.length;i++) {
    const known=await step(body.proofs[i]);if(known.value.root_version>current.root_version)break;
    const stored=await readVersion(repo.db,scope,known.value.root_version);if(!stored||stored.trust_digest!==known.digest)conflict();
  }
  const suffix=body.proofs.slice(i),steps=[];let final;
  if(!current) {
    final=await verifyReleaseBootstrap(suffix[0],{expectedTrustHash:bootstrap,expected:scope,now});
    if(suffix.length>1)final=await verifyReleaseRootChain(suffix.slice(1),{trusted:final,expected:scope,now});
  } else if(suffix.length)final=await verifyReleaseRootChain(suffix,{trusted:current.trust,expected:scope,now});
  // Verified: one row per new version; same-version replays inside the chain add nothing.
  for(const p of suffix){const x=await step(p);if(x.value.root_version>(steps.at(-1)?.value.root_version??current?.root_version??0))steps.push(x);}
  const lastKnown=i>0?await step(body.proofs[i-1]):null;
  if(!steps.length&&lastKnown?.value.root_version!==current.root_version)conflict();
  const target=steps.at(-1)??{value:current.trust,digest:current.trust_digest};
  const fresh=freshUntil(target.value.expires_at,target.value.not_before,target.value.policy.max_clock_skew_ms);
  const head={root_version:target.value.root_version,trust_digest:target.digest,metadata_epoch:target.value.metadata_epoch};
  const replay=()=>commit(repo,crypto.randomUUID(),now,'already_current',all(currentIs(scope,head),fresh),[],{admin,audit:{action:'RELEASE_TRUST_CURRENT',resource:head.trust_digest}}).then(()=>view(scope,head,'already_current'));
  if(!steps.length)return replay();
  return guarded(async()=>{
    await commit(repo,id,now,'adopted',all(currentIs(scope,current),fresh),trustSteps(scope,steps,current),{admin,audit:{action:'RELEASE_TRUST_ADOPTED',resource:head.trust_digest}});
    return view(scope,head,'adopted');
  },async()=>{const now2=await readCurrent(repo.db,scope);if(now2?.trust_digest!==head.trust_digest)conflict();return replay();});
}

async function adoptAttestation(body,env,s,repo,admin,id,now) {
  fields(body,['scope','attestation']);const {scope}=anchor(env,body.scope);
  const current=await readCurrent(repo.db,scope);if(!current)throw new HttpError(503,'RELEASE_TRUST_UNAVAILABLE');
  const envelope=body.attestation,payload=await verifyReleaseAttestation(envelope,{trust:current.trust,expected:scope,now});
  // Central check = signature under the current Trust plus the independently read binding; no device State is invented here.
  const binding=await readBinding(repo.db,scope,payload.core.code_seq);if(binding&&binding.release_id!==payload.release_id)conflict();
  const signer=current.trust.release_keys.find(k=>k.kid===envelope.kid),manifest=await hashReleaseManifest(payload);
  const row={manifest_digest:manifest,trust_digest:current.trust_digest,code_seq:payload.core.code_seq,release_id:payload.release_id,metadata_epoch:payload.metadata_epoch,signer_kid:signer.kid,
    issued_at:payload.issued_at,not_before:payload.not_before,expires_at:payload.expires_at,signer_not_before:signer.not_before,signer_expires_at:signer.expires_at,attestation:canonical(envelope)};
  const deadline=Math.min(payload.expires_at,signer.expires_at,current.trust.expires_at);
  const guard=all(currentIs(scope,current),freshUntil(deadline,payload.not_before,current.trust.policy.max_clock_skew_ms),bindingFree(scope,row.code_seq,row.release_id));
  const existing=await readAttestation(repo.db,manifest,current.trust_digest),code=existing&&binding?'already_current':'adopted';
  const write=()=>commit(repo,crypto.randomUUID(),now,'already_current',guard,[],{admin,audit:{action:'RELEASE_ATTESTATION_CURRENT',resource:manifest}});
  const result=c=>({code:c,scope,manifest_digest:manifest,release_id:row.release_id,code_seq:row.code_seq,trust_digest:current.trust_digest});
  if(code==='already_current')return write().then(()=>result(code));
  return guarded(async()=>{await commit(repo,id,now,'adopted',guard,attestationWrites(scope,row),{admin,audit:{action:'RELEASE_ATTESTATION_ADOPTED',resource:manifest}});return result('adopted');},
    async()=>{if(!await readAttestation(repo.db,manifest,current.trust_digest))conflict();return write().then(()=>result('already_current'));});
}

async function readReleases(body,env,s,repo,admin,id,now) {
  fields(body,['scope']);const {scope}=anchor(env,body.scope);
  const current=await readCurrent(repo.db,scope),rows=await summary(repo.db,scope);
  await commit(repo,id,now,'read',currentIs(scope,current),[],{admin,audit:{action:'RELEASE_VIEWED',resource:scope.stream_id}});
  return {code:'ok',scope,current:current&&{root_version:current.root_version,trust_digest:current.trust_digest,metadata_epoch:current.metadata_epoch},...rows};
}

const ADMIN_ROUTES=Object.freeze({
  '/admin/v1/releases/trust/adopt':adoptTrust,
  '/admin/v1/releases/attestations/adopt':adoptAttestation,
  '/admin/v1/releases/read':readReleases,
});
/** Self Console only (customer Console never routes here); the caller has set identity.guard and verified CSRF. */
export async function releaseAdminMutation(path,body,env,s,repo,identity,id,now) {
  enabled(env);if(s.tenant!=='self'||!identity?.guard)deny();
  if(!Object.hasOwn(ADMIN_ROUTES,path))throw new HttpError(400,'UNKNOWN_ROUTE');
  if(!Number.isSafeInteger(identity.csrfExpiresAt))throw new HttpError(403,'CSRF_DENIED');
  return ADMIN_ROUTES[path](body,env,s,repo,{...identity,subject:await actorRef(identity)},id,now);
}

async function deviceTrust(body,env,s,repo,auth,id,now) {
  fields(body,['scope','known_root_version']);const {scope}=anchor(env,body.scope);
  invalid(Number.isSafeInteger(body.known_root_version)&&body.known_root_version>=0);
  const current=await readCurrent(repo.db,scope);if(!current)throw new HttpError(503,'RELEASE_TRUST_UNAVAILABLE');
  // One version per answer; the device verifies the chain up to current itself and never adopts an intermediate as authority.
  const next=body.known_root_version<current.root_version?await readVersion(repo.db,scope,body.known_root_version+1):null;
  await commit(repo,id,now,'read',currentIs(scope,current),[],{auth});
  return {code:'ok',scope,current_root_version:current.root_version,root_version:next?.root_version??null,proof:next?strictJSON(next.proof):null};
}
async function deviceAttestation(body,env,s,repo,auth,id,now) {
  fields(body,['scope']);const {scope}=anchor(env,body.scope);
  const current=await readCurrent(repo.db,scope);if(!current)throw new HttpError(503,'RELEASE_TRUST_UNAVAILABLE');
  const skew=current.trust.policy.max_clock_skew_ms,chosen=await selectCurrent(repo.db,scope,current,skew);
  await commit(repo,id,now,'read',selectionIs(scope,current,skew,chosen?.manifest_digest??null),[],{auth});
  return {code:'ok',scope,root_version:current.root_version,trust_digest:current.trust_digest,attestation:chosen?.attestation??null};
}
export const RELEASE_DEVICE_ROUTES=Object.freeze({'/v2/releases/trust':deviceTrust,'/v2/releases/attestations/current':deviceAttestation});

/** Route factory for the existing support host (same shape as diagnostics). Reads are metered against the device tenant. */
export function createReleaseBroker(clock=()=>Date.now(),{observer=null}={}) {
  return {async fetch(request,env) {
    const id=crypto.randomUUID();
    try {
      const path=boundary(request,env,'SUPPORT_HOST');enabled(env);envScope(env);
      if(request.method!=='POST'||request.headers.has('range')||!Object.hasOwn(RELEASE_DEVICE_ROUTES,path))throw new HttpError(400,'UNKNOWN_ROUTE');
      const {raw,body}=await readJSON(request),now=clock();
      if(raw[0]===239&&raw[1]===187&&raw[2]===191)throw new HttpError(400,'INVALID_JSON');
      const s=await resolveDeviceScope(env.FLEET_DB,{device_id:request.headers.get('x-sdc-device'),key_id:request.headers.get('x-sdc-key-id')},env);
      if(s.environment!==env.ENVIRONMENT)throw new HttpError(403,'SCOPE_DENIED');
      const repo=new FleetRepository(env.FLEET_DB,clock,{tenant:s.tenant,globalLimits:true}),auth=await verifyDevice(request,raw,env,s,repo,now);
      deviceAuth(env,s,auth);
      return response(200,await RELEASE_DEVICE_ROUTES[path](body,env,s,repo,auth,id,now),id);
    } catch(error) {
      await reportPlatformFailure(observer,'support',error,env,clock());
      return response(error instanceof HttpError?error.status:503,{code:error instanceof HttpError?error.code:'RELEASE_UNAVAILABLE'},id);
    }
  }};
}
