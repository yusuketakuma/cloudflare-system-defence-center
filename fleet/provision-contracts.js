import { HttpError, exactFields, strictJSON, digest } from '../src/security.js';
import { uuid } from './crypto.js';
import { canonical } from './support/contracts.js';

export { canonical };
export const PROVISION_CHANNEL='authenticated-console-manual-v1';
export const PROVISION_VALIDATOR='sdc.provision.validator.v1';
export const PROVISION_MAX=2147483647;
const purposes={monitor:[],support:['operation','execution-grant','consent-preview'],restart:['restart-operation','restart-execution-grant','restart-consent-preview'],
  auto:['mcs-auto-offer-v3','mcs-auto-compatibility-v3','mcs-auto-grant-v3','mcs-auto-ack-v3','mcs-auto-status-v3','mcs-auto-health-ack-v3','mcs-auto-consent-preview-v3','mcs-auto-consent-receipt-v3']};
const check=(ok,code='INVALID_PROVISION')=>{if(!ok)throw new HttpError(400,code);};
const object=value=>value!==null&&typeof value==='object'&&!Array.isArray(value);
export const provisionHash=value=>typeof value==='string'&&/^[0-9a-f]{64}$/.test(value);
export const provisionTime=value=>Number.isSafeInteger(value)&&value>=0;
export const provisionGeneration=(value,min=0)=>Number.isInteger(value)&&value>=min&&value<=PROVISION_MAX;
export function provisionOrigin(value) {
  check(typeof value==='string'&&value.length<=260&&/^https:\/\/[a-z0-9.-]+(?::443)?$/.test(value));
  let url;try{url=new URL(value);}catch{check(false);}
  check(url.protocol==='https:'&&!url.username&&!url.password&&!url.search&&!url.hash&&url.pathname==='/'&&!url.port&&
    url.hostname.split('.').length>=2&&url.hostname.length<=253&&url.hostname.split('.').every(label=>label.length<=63&&/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)));
  return value;
}
function pinShape(key,profile) {
  exactFields(key,['kid','purposes','spki','not_before','expires_at']);
  check(typeof key.kid==='string'&&/^[A-Za-z0-9_-]{1,64}$/.test(key.kid));
  check(Array.isArray(key.purposes)&&key.purposes.length>=1&&key.purposes.length<=purposes[profile].length&&new Set(key.purposes).size===key.purposes.length&&key.purposes.every(p=>purposes[profile].includes(p)));
  check(typeof key.spki==='string'&&key.spki.length<=2731&&/^[A-Za-z0-9_-]+$/.test(key.spki)&&provisionTime(key.not_before)&&provisionTime(key.expires_at)&&key.expires_at>key.not_before);
}
export async function provisionPolicy(env) {
  if(env.PROVISION_ENABLED!=='true')throw new HttpError(403,'SCOPE_DENIED');
  try {
    check(typeof env.PROVISION_POLICY==='string'&&new TextEncoder().encode(env.PROVISION_POLICY).length<=16384);
    const value=strictJSON(env.PROVISION_POLICY);
    exactFields(value,['schema_version','issuer_ref','policy_revision','channel_ref','profiles']);
    check(value.schema_version==='sdc.provision.policy.v1'&&typeof value.issuer_ref==='string'&&/^[a-z0-9][a-z0-9_-]{0,63}$/.test(value.issuer_ref)&&uuid(value.policy_revision)&&value.channel_ref===PROVISION_CHANNEL);
    check(Array.isArray(value.profiles)&&value.profiles.length>=1&&value.profiles.length<=4&&new Set(value.profiles.map(p=>p?.profile_id)).size===value.profiles.length);
    provisionOrigin('https://'+env.CONSOLE_HOST);
    for(const profile of value.profiles) {
      exactFields(profile,['profile_id','origin','audience','pins']);
      check(Object.hasOwn(purposes,profile.profile_id));provisionOrigin(profile.origin);
      check(typeof profile.audience==='string'&&/^[a-zA-Z0-9:_-]{1,100}$/.test(profile.audience));
      check(Array.isArray(profile.pins)&&profile.pins.length<=8&&(profile.profile_id==='monitor'?profile.pins.length===0:profile.pins.length>=1));
      check(new Set(profile.pins.map(k=>k?.kid)).size===profile.pins.length);
      for(const key of profile.pins) {
        pinShape(key,profile.profile_id);
        const raw=Uint8Array.from(atob(key.spki.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-key.spki.length%4)%4)),c=>c.charCodeAt(0));
        check(btoa(String.fromCharCode(...raw)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')===key.spki);
        const pub=await crypto.subtle.importKey('spki',raw,{name:'RSA-PSS',hash:'SHA-256'},false,['verify']),a=pub.algorithm;
        check(a.modulusLength===3072&&a.publicExponent.length===3&&a.publicExponent[0]===1&&a.publicExponent[1]===0&&a.publicExponent[2]===1);
      }
      check(purposes[profile.profile_id].every(p=>profile.pins.some(k=>k.purposes.includes(p))));
    }
    return {value,hash:await digest(canonical(value))};
  }catch{throw new HttpError(503,'PROVISION_CONFIG_UNAVAILABLE');}
}
const controls={issue:['issue_id','root_id','profile_id','enrollment_id','device_id','expected_generation','expected_provision_id'],read:['provision_id','root_id'],revoke:['revoke_id','provision_id','root_id','bundle_hash','expected_generation'],status:['provision_id','root_id','bundle_hash','local_receipt_id'],ack:['ack_id','provision_id','root_id','bundle_hash','local_receipt_id','applied_at']};
export function validateProvisionControl(kind,body) {
  check(Object.hasOwn(controls,kind)&&object(body));exactFields(body,['schema_version',...controls[kind]]);
  check(body.schema_version===`sdc.provision.${kind}.v1`);
  for(const key of controls[kind]) {
    if(['expected_generation','applied_at','profile_id','bundle_hash','device_id','expected_provision_id'].includes(key))continue;
    check(uuid(body[key]));
  }
  if(kind==='issue') {
    check(Object.hasOwn(purposes,body.profile_id)&&provisionGeneration(body.expected_generation)&&body.expected_generation<PROVISION_MAX);
    check(body.expected_generation===0?body.expected_provision_id===null:uuid(body.expected_provision_id));
    check(body.profile_id==='monitor'?body.device_id===null:uuid(body.device_id));
  }
  if(kind==='revoke')check(provisionGeneration(body.expected_generation,1)&&body.expected_generation<PROVISION_MAX);
  if(Object.hasOwn(body,'bundle_hash'))check(provisionHash(body.bundle_hash));
  if(kind==='ack')check(provisionTime(body.applied_at));
  return body;
}
