import { HttpError, exactFields } from '../../src/security.js';
import { platformFault, VERSIONS, PLATFORM_COMPONENTS, PLATFORM_CODES, LIMITS } from './contracts.js';

// 実装側の *_{KIND}_UNAVAILABLE(例: GLOBAL_LIMITS_UNAVAILABLE, MCS_AUTO_SIGNING_UNAVAILABLE)
// を PLATFORM_CODES の語彙へ正規化する。語彙に無いコードは従来通り 'UNEXPECTED'。
const normalizeCode=code=>{
  if(!code||PLATFORM_CODES.includes(code))return code??'UNEXPECTED';
  for(const kind of ['D1','ACCESS','KEY','SIGNING','LIMITS','CONFIG'])if(code.includes(kind))return `${kind}_UNAVAILABLE`;
  return 'UNEXPECTED';
};
export async function reportPlatformFailure(observer,component,error,env,now,{status=error instanceof HttpError?error.status:503}={}) {
  if(env.DIAGNOSTICS_ENABLED!=='true'||status<500)return {state:'disabled'};
  return platformFault(observer,{component,code:normalizeCode(error?.code)},now);
}

// Native logging acceptance is not proof of persistence, alert delivery or incident resolution.
export function createPlatformLogObserver(write=record=>console.error(record)) {
  return async (record,{signal}={})=>{
    try {
      exactFields(record,['schema_version','component','code','bucket_start']);
      if(record.schema_version!==VERSIONS.platformFault||!PLATFORM_COMPONENTS.includes(record.component)
        ||!PLATFORM_CODES.includes(record.code)||!Number.isSafeInteger(record.bucket_start)
        ||record.bucket_start<0||record.bucket_start%LIMITS.bucket_ms!==0||signal?.aborted)return false;
      const fixed=Object.freeze({schema_version:VERSIONS.platformFault,component:record.component,
        code:record.code,bucket_start:record.bucket_start});
      const accepted=await write(fixed);
      return !signal?.aborted&&(accepted===undefined||accepted===true);
    } catch {return false;}
  };
}
