import { hashPayload, hashConsentBinding, validateTypedPayload } from './contracts.js';
import { signatureCodec, signatureCheck as check, signatureFail as fail } from './signature-codec.js';

const purposes=['operation','execution-grant','consent-preview'];
async function typed(purpose,payload,now,allowExpired=false) {
  let v;
  try {v=validateTypedPayload(purpose,payload,{now,allowExpired});}catch{fail();}
  if(purpose==='operation')check(v.payload_hash===await hashPayload(v));
  if(purpose==='consent-preview')check(v.consent_binding_hash===await hashConsentBinding(v));
  return v;
}
function expectedFields(expected,payload) {
  check(expected!==undefined&&expected!==null&&typeof expected==='object'&&!Array.isArray(expected));
  for(const [key,value]of Object.entries(expected)) {
    check(Object.hasOwn(payload,key)&&(value===null||['string','number','boolean'].includes(typeof value))&&payload[key]===value,'SUPPORT_SIGNATURE_SCOPE_DENIED');
  }
}
const codec=signatureCodec({purposes,typed,expectedFields,expectedRejectCode:'SUPPORT_SIGNATURE_INVALID'});

/** Internal primitive: caller must authorize the current typed record and persist its CAS before release. */
export const signSupportPayload=(payload,options)=>codec.sign(payload,options);

/** No fetch or key discovery. expected is an explicit flat binding dictionary, never inferred from HTTP. */
export const verifySupportEnvelope=(envelope,options)=>codec.verify(envelope,options);
