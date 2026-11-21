import { CONFIG_PURPOSES, CONFIG_EXPECTED_FIELDS, validateConfigTypedPayload } from './config-wire.js';
import { signatureCodec, signatureCheck as check, signatureFail as fail, canonical } from './signature-codec.js';

const purposes=CONFIG_PURPOSES;
const commonBindings=[...CONFIG_EXPECTED_FIELDS,'operation_id'];
const requiredBindings={
  'config-consent-preview':commonBindings,
  'config-operation':[...commonBindings,'changes','effect_expires_at','intent_hash','approval_hash','preview_id','preview_payload_hash','local_change_receipt_id','local_change_receipt_hash'],
  'config-execution-grant':[...commonBindings,'changes','effect_expires_at','payload_hash','receipt_id','admission_id','owner_generation'],
};
async function typed(purpose,payload,now,allowExpired=false) {
  try {return await validateConfigTypedPayload(purpose,payload,{now,allowExpired});}catch{fail();}
}
function expectedFields(expected,payload,purpose) {
  check(requiredBindings[purpose].every(key=>Object.hasOwn(expected,key)),'SUPPORT_SIGNATURE_SCOPE_DENIED');
  for(const [key,value]of Object.entries(expected))check(Object.hasOwn(payload,key)&&canonical(value)===canonical(payload[key]),'SUPPORT_SIGNATURE_SCOPE_DENIED');
}
const codec=signatureCodec({purposes,typed,expectedFields});

// The common framing is retained; the closed config purpose list prevents a key from crossing families.
export const signConfigPayload=(payload,options)=>codec.sign(payload,options);
export const verifyConfigEnvelope=(envelope,options)=>codec.verify(envelope,options);
