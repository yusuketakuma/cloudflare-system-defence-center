import { HttpError, exactFields } from '../../src/security.js';
import { validateApplyPolicy } from './apply-wire.js';

export const REGISTRATION_PURPOSE='release-apply-registration-current';
export const REGISTRATION_REQUEST='sdc.release.registration-request.v1';
export const REGISTRATION_PROOF='sdc.release.registration-current.v1';
export const REGISTRATION_RESPONSE='sdc.release.registration-response.v1';
export const REGISTRATION_TTL_MS=30000;
export const REGISTRATION_SCOPE=['product','audience','tenant','installation','device_id','environment','claim_id','key_id','realm_epoch','policy_epoch','device_epoch'];
export const REGISTRATION_EXPECTED=[...REGISTRATION_SCOPE,'request_id','expected_registration_id'];
const check=ok=>{if(!ok)throw new HttpError(400,'RELEASE_REGISTRATION_INVALID');};
// Options objects are caller-owned too: null or a non-object is an invalid contract input, never a TypeError.
const opts=v=>{check(v===undefined||(v!==null&&typeof v==='object'&&!Array.isArray(v)));return v??{};};
const integer=v=>Number.isSafeInteger(v)&&v>=0,positive=v=>integer(v)&&v>0;
const uuid=v=>typeof v==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(v);
const hash=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const slug=v=>typeof v==='string'&&/^[a-z0-9][a-z0-9_-]{0,63}$/.test(v);

export function validateRegistrationRequest(v) {
  exactFields(v,['schema_version','request_id','expected_registration_id']);
  check(v.schema_version===REGISTRATION_REQUEST&&uuid(v.request_id)&&(v.expected_registration_id===null||uuid(v.expected_registration_id)));
  return v;
}

/** A fresh signed registry snapshot, never an execution grant or a connectivity result. */
export function validateRegistrationProof(v,options) {
  const{now=Date.now()}=opts(options);
  exactFields(v,['schema_version',...REGISTRATION_EXPECTED,'authority_revision','authority_sha256','status','owner','registration','issued_at','not_before','expires_at']);
  check(v.schema_version===REGISTRATION_PROOF&&v.product==='hermes-mcs'&&v.tenant==='self'&&slug(v.installation)
    &&typeof v.audience==='string'&&/^[A-Za-z0-9:_-]{1,100}$/.test(v.audience)
    &&typeof v.environment==='string'&&/^[a-z0-9_-]{1,32}$/.test(v.environment)
    &&typeof v.realm_epoch==='string'&&/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/.test(v.realm_epoch)
    &&['device_id','claim_id','key_id','request_id'].every(k=>uuid(v[k]))
    &&(v.expected_registration_id===null||uuid(v.expected_registration_id))
    &&positive(v.policy_epoch)&&positive(v.device_epoch)&&positive(v.authority_revision)&&hash(v.authority_sha256));
  check(['issued_at','not_before','expires_at'].every(k=>integer(v[k]))&&integer(now)
    &&v.issued_at===v.not_before&&v.issued_at<v.expires_at&&v.expires_at-v.issued_at<=REGISTRATION_TTL_MS
    &&v.not_before<=now+1000&&now<v.expires_at);
  check(['registered','not_registered','revoked','expired','changed'].includes(v.status));
  if(['not_registered','revoked'].includes(v.status)) {
    check(v.owner===null&&v.registration===null&&(v.status==='not_registered')===(v.expected_registration_id===null));
  } else {
    validateApplyPolicy({schema_version:'sdc.release.apply-policy.v1',policy_revision:v.authority_revision,owners:[v.owner],device_registrations:[v.registration]});
    check(v.owner.owner_evidence_sha256!=='0'.repeat(64)&&v.registration.device_evidence_sha256!=='0'.repeat(64));
    check(REGISTRATION_SCOPE.filter(k=>k!=='audience').every(k=>v.registration[k]===v[k]));
    const current=v.registration.not_before<=v.issued_at&&v.issued_at<v.registration.expires_at;
    check(v.status==='expired'?!current:current&&v.expires_at<=v.registration.expires_at);
    if(v.status==='registered')check(v.expected_registration_id===null||v.expected_registration_id===v.registration.registration_id);
    if(v.status==='changed')check(v.expected_registration_id!==null&&v.expected_registration_id!==v.registration.registration_id);
  }
  return v;
}
