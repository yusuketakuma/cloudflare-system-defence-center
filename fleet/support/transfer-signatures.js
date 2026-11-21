import { TRANSFER_PURPOSES, TRANSFER_EXPECTED_FIELDS, validateTransferTypedPayload } from './transfer-wire.js';
import { signatureCodec, signatureCheck as check, signatureFail as fail, canonical } from './signature-codec.js';

const purposes=TRANSFER_PURPOSES;
const requiredBindings=[...TRANSFER_EXPECTED_FIELDS,'transfer_id','direction'];
async function typed(purpose,payload,now,allowExpired=false) {
  try {return await validateTransferTypedPayload(purpose,payload,{now,allowExpired});}catch{fail();}
}
function expectedFields(expected,payload) {
  check(requiredBindings.every(key=>Object.hasOwn(expected,key)),'SUPPORT_SIGNATURE_SCOPE_DENIED');
  for(const [key,value]of Object.entries(expected))check(Object.hasOwn(payload,key)&&canonical(value)===canonical(payload[key]),'SUPPORT_SIGNATURE_SCOPE_DENIED');
}
const codec=signatureCodec({purposes,typed,expectedFields});

// Same envelope text as R4a/R4b; the closed purpose list keeps an R4c key from signing an older family and vice versa.
export const signTransferPayload=(payload,options)=>codec.sign(payload,options);
export const verifyTransferEnvelope=(envelope,options)=>codec.verify(envelope,options);
