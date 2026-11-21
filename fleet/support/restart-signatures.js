import { exactFields } from '../../src/security.js';
import { validateRestartTypedPayload } from './restart-wire.js';
import { signatureCodec, signatureCheck as check, signatureFail as fail, canonical } from './signature-codec.js';

const purposes=['restart-operation','restart-execution-grant','restart-consent-preview'];
const requiredBindings=['tenant','installation','device_id','environment','case_id','audience','claim_id','key_id','realm_epoch','policy_epoch','device_epoch','case_epoch','local_consent_epoch','service_revision','params'];
async function typed(purpose,payload,now,allowExpired=false) {
  try {return await validateRestartTypedPayload(purpose,payload,{now,allowExpired});}catch{fail();}
}
function expectedFields(expected,payload) {
  check(requiredBindings.every(key=>Object.hasOwn(expected,key)),'SUPPORT_SIGNATURE_SCOPE_DENIED');
  try {exactFields(expected.params,['service_id','expected_runtime_generation','effects_profile']);}catch{fail();}
  for(const [key,value]of Object.entries(expected))check(Object.hasOwn(payload,key)&&canonical(value)===canonical(payload[key]),'SUPPORT_SIGNATURE_SCOPE_DENIED');
}
const codec=signatureCodec({purposes,typed,expectedFields});

/** Typed internal signer only; the owner must authorize and durably commit its current CAS before releasing bytes. */
export const signRestartPayload=(payload,options)=>codec.sign(payload,options);

/** No key discovery. All expected bindings come from independently retained local approval/registration. */
export const verifyRestartEnvelope=(envelope,options)=>codec.verify(envelope,options);
