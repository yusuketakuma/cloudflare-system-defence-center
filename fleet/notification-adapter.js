import { strictJSON } from '../src/security.js';

const encoder=new TextEncoder();
const hex=bytes=>[...bytes].map(b=>b.toString(16).padStart(2,'0')).join('');
async function hmac(secret,text) {
  const key=await crypto.subtle.importKey('raw',encoder.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  return hex(new Uint8Array(await crypto.subtle.sign('HMAC',key,encoder.encode(text))));
}
const bindings=['notice_id','payload_hash','tenant','device_id','installation','environment','target_id'];
const echo=request=>Object.fromEntries(bindings.map(k=>[k,request[k]]));
const origin=url=>typeof url==='string'&&/^https:\/\/[A-Za-z0-9][A-Za-z0-9.-]*(?::\d{1,5})?(\/[A-Za-z0-9._~!$&'()*+,;=:@%-]*)?$/.test(url)&&new TextEncoder().encode(url).length<=512;

// 通知deliveryの実adapter: outbox側は capabilities/応答投影を検証済みなので、
// ここでは「登録originへ固定payloadをHMAC署名してPOST」だけを実装する。
// channelsは {"<tenant>/<target_id>":{url,secret}} の静的map(env.NOTIFY_CHANNELS JSON)。
// secret値はsecrets store経由のenvからのみ来る前提で、payloadや応答へは載せない。
export function createNotificationAdapter({fetcher=fetch,channels={}}={}) {
  const channel=async request=>{
    const c=typeof channels==='function'?await channels(request):channels?.[`${request.tenant}/${request.target_id}`];
    return c&&origin(c.url)&&typeof c.secret==='string'&&c.secret.length>=32&&c.secret.length<=256?c:null;
  };
  return {capabilities:{tenantScoped:true,stableReceipts:true,inspectable:true},
    async dispatch(request,{signal}={}) {
      const c=await channel(request);
      if(!c)return {...echo(request),status:'rejected',receipt_id:'unrouted',no_delivery:true,retryable:false};
      const body=JSON.stringify(request.notice);
      const res=await fetcher(c.url,{method:'POST',redirect:'manual',
        headers:{'content-type':'application/json','x-sdc-notice':request.notice_id,'x-sdc-signature':`v1=${await hmac(c.secret,body)}`},
        body,signal});
      if(res.status>=200&&res.status<300)return {...echo(request),status:'accepted',receipt_id:res.headers.get('x-sdc-receipt')??request.notice_id};
      // 一時系(429/5xx/timeout)は投げてunknown化→inspect側で収束する(重複POSTしない設計)。
      if(res.status===408||res.status===429||res.status>=500)throw new Error('NOTIFICATION_TRANSIENT');
      return {...echo(request),status:'rejected',receipt_id:`http-${res.status}`,no_delivery:true,retryable:false};
    },
    async inspect(request,{signal}={}) {
      const c=await channel(request);if(!c)throw new Error('NOTIFICATION_UNROUTABLE');
      const url=new URL(c.url);url.searchParams.set('notice_id',request.notice_id);
      const res=await fetcher(url,{method:'GET',redirect:'manual',headers:{'x-sdc-signature':`v1=${await hmac(c.secret,request.notice_id)}`},signal});
      if(res.status===404)return {...echo(request),status:'rejected',receipt_id:request.notice_id,no_delivery:true,retryable:false};
      if(!res.ok)throw new Error('NOTIFICATION_INSPECT');
      const body=strictJSON(await res.text());
      if(body&&body.delivered===true)return {...echo(request),status:'accepted',receipt_id:typeof body.receipt_id==='string'?body.receipt_id:request.notice_id};
      return {...echo(request),status:'rejected',receipt_id:request.notice_id,no_delivery:true,retryable:body?.retryable===true};
    }};
}
