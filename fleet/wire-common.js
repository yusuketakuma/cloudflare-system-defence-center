import { HttpError, exactFields, strictJSON } from '../src/security.js';
import { canonical } from './support/contracts.js';

const encoder=new TextEncoder();

export const wireFail=(status,code)=>(..._args)=>{throw new HttpError(status,code);};

/** Shared wire-validator scaffold. family固有のエラーコードは fail 注入で吸収する。
 *  byteLimit: canonical文字列長ではなくUTF-8バイト長で上限検査するfamily用(apply)。 */
export function wireHelpers(fail,{byteLimit=false}={}) {
  const check=ok=>{if(!ok)fail();};
  const match=(v,re)=>typeof v==='string'&&re.test(v);
  const hex=v=>match(v,/^[0-9a-f]{64}$/);
  const integer=v=>Number.isSafeInteger(v)&&v>=0&&!Object.is(v,-0);
  const positive=v=>integer(v)&&v>0;
  const bool=v=>typeof v==='boolean';
  const fields=(v,names,versioned=true)=>{try{exactFields(v,versioned?['schema_version',...names]:names);}catch{fail();}};
  function input(value,limit=8192) {
    try {
      if(typeof value==='string'||value instanceof Uint8Array) {
        check((typeof value==='string'?encoder.encode(value).length:value.byteLength)<=limit);
        value=strictJSON(typeof value==='string'?value:new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(value));
      }
      const json=canonical(value);check((byteLimit?encoder.encode(json).length:json.length)<=limit);return strictJSON(json);
    }catch{fail();}
  }
  return {encoder,check,match,hex,integer,positive,bool,fields,input};
}
