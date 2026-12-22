import { signatureCodec, signatureCheck as check, signatureFail as fail, canonical } from '../support/signature-codec.js';
import { APPLY_PURPOSES, APPLY_EXPECTED_FIELDS, validateApplyTypedPayload } from './apply-wire.js';
import { REGISTRATION_PURPOSE, REGISTRATION_EXPECTED, validateRegistrationProof } from './registration.js';

// R5b operation authorization signatures (Broker-held operation key, dedicated pin list). Never the release or root signing secret.
const releaseCodec=(purposes,required,validate)=>signatureCodec({purposes,
  async typed(purpose,payload,now,allowExpired=false) {
    try {return await validate(purpose,payload,{now,allowExpired});}catch{fail();}
  },
  expectedFields(expected,payload) {
    check(required.every(key=>Object.hasOwn(expected,key)),'SUPPORT_SIGNATURE_SCOPE_DENIED');
    for(const [key,value]of Object.entries(expected))check(Object.hasOwn(payload,key)&&canonical(value)===canonical(payload[key]),'SUPPORT_SIGNATURE_SCOPE_DENIED');
  }});

// Closed codecs keep the registration proof disjoint from every execution purpose.
const apply=releaseCodec(APPLY_PURPOSES,APPLY_EXPECTED_FIELDS,validateApplyTypedPayload);
const registration=releaseCodec([REGISTRATION_PURPOSE],REGISTRATION_EXPECTED,(_purpose,payload,{now,allowExpired})=>{check(!allowExpired);return validateRegistrationProof(payload,{now});});

/** Typed internal signers only; the caller must authorize and durably commit its current CAS before releasing bytes. */
export const signApplyPayload=(payload,options)=>apply.sign(payload,options);
export const signRegistrationPayload=(payload,options)=>registration.sign(payload,options);
/** No key discovery. All expected bindings come from independently retained local approval and registration. */
export const verifyApplyEnvelope=(envelope,options)=>apply.verify(envelope,options);
export const verifyRegistrationEnvelope=(envelope,options)=>registration.verify(envelope,options);
