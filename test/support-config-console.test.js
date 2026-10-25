import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { configContent, jst } from '../fleet/console.js';

const NOW=1792663200000,uid=n=>`00000000-0000-4000-8000-${String(n).padStart(12,'0')}`;
const CASE={case_id:uid(1),device_id:uid(2),state:'open',case_epoch:3,expires_at:NOW+1800000,content_expires_at:NOW+604800000};
const CONSENT={active:true,local_consent_epoch:4,expires_at:CASE.expires_at};
const PREFIX='/tenants/tenant-a/installation-a';
const profile=()=>({excerpt_transfer_id:uid(3),config_profile_id:'support-poll',base_revision:7,from:60,expires_at:NOW+600000});
const operation=(changes={})=>({operation_id:uid(4),config_profile_id:'support-poll',base_revision:7,changes:[{key:'poll_interval_seconds',from:60,to:30}],effect_expires_at:NOW+300000,intent_hash:'a'.repeat(64),approval_hash:null,
  operation:{state:'proposed',state_revision:0,slot_held:true,integrity_hold:false,cleanup_requested:false},report:null,...changes});
const content=({registered=true,excerpts=[profile()],operations=[],c=CASE,consent=CONSENT,admin=true,operate=true,prefix=PREFIX}={})=>configContent({registered,excerpts,view:{case_id:c.case_id,device_id:c.device_id,operations}},c,consent,{admin,operate},prefix,NOW);
const formInputs=html=>Object.fromEntries([...html.matchAll(/<input[^>]*name="([^"]+)"[^>]*value="([^"]*)"/g)].map(m=>[m[1],m[2]]));

test('R4c2 Console uses only the verified excerpt and closed typed profile with scoped stable form IDs',()=>{
  for(const prefix of ['',PREFIX]) {
    const html=content({prefix}),inputs=formInputs(html);
    assert.ok(html.includes('data-api="'+prefix+'/admin/v1/support/configurations/operations/propose"'));
    assert.ok(html.includes('href="'+prefix+'/support/'+CASE.case_id+'/'+CASE.device_id+'"'));
    for(const key of ['proposal_id','operation_id'])assert.match(inputs[key],/^[0-9a-f-]{36}$/);
    assert.notEqual(inputs.proposal_id,inputs.operation_id);
    assert.equal(inputs.case_id,CASE.case_id);assert.equal(inputs.device_id,CASE.device_id);
    assert.equal(inputs.case_epoch,'3');assert.equal(inputs.local_consent_epoch,'4');assert.equal(inputs.excerpt_transfer_id,uid(3));assert.equal(inputs.config_profile_id,'support-poll');assert.equal(inputs.from,'60');
    assert.match(html,/<select name="to"><option value="30">30秒/);
    assert.match(html,/name="duration_minutes" type="number" min="1" max="30" step="1" value="5"/);
    assert.match(html,/基準世代: 7/);assert.ok(html.includes(jst(CASE.expires_at)));
    assert.ok(!Object.hasOwn(inputs,'base_revision'));
    assert.doesNotMatch(html,/<textarea|type="file"|name="(?:path|url|secret|token|command|settings)"/);
  }
  const invalid=[{...profile(),from:null},{...profile(),base_revision:null},{...profile(),expires_at:NOW}];
  assert.ok(!content({excerpts:invalid}).includes('data-configuration="propose"'));
});

test('R4c2 Console separates registration read access approval and cleanup while preserving unknown and holds',()=>{
  const unknown=operation({effect_expires_at:NOW-1,operation:{state:'restore_unknown',state_revision:5,slot_held:true,integrity_hold:true,cleanup_requested:true}});
  const html=content({registered:false,operations:[unknown]});
  for(const text of ['registered:false','未登録・未受入','復帰結果不明','保持中','自動解除しません','復帰要求（cleanup_requested）','writer終端は未確認','報告は未取得','未実行・成功を意味しません'])assert.ok(html.includes(text),text);
  assert.doesNotMatch(html,/data-configuration="(?:propose|approve|revoke)"/);
  const proposed=operation();
  assert.ok(content({operations:[proposed],admin:true,operate:false}).includes('data-configuration="approve"'));
  const readOnly=content({operations:[proposed],admin:false,operate:false});assert.doesNotMatch(readOnly,/data-configuration=/);
  const operator=content({operations:[proposed],admin:false});assert.doesNotMatch(operator,/data-configuration="(?:approve|revoke)"/);
  assert.ok(content({registered:false,operations:[operation({operation:{...proposed.operation,state:'unknown'}})]}).includes('data-configuration="revoke"'));
  for(const options of [{c:{...CASE,state:'closed'}},{consent:{...CONSENT,active:false}},{c:{...CASE,expires_at:NOW+59999}}])assert.ok(!content(options).includes('data-configuration="propose"'));
  assert.ok(!content({operations:[operation({effect_expires_at:NOW})]}).includes('data-configuration="approve"'));
});

test('R4c2 Console escapes all operation and excerpt attributes and does not infer success from a report',()=>{
  const value='<img src=x onerror="synthetic">',op=operation({operation_id:value,intent_hash:value,approval_hash:value,config_profile_id:value,changes:[{key:value,from:60,to:30}],report:{report_id:value,phase:'apply',state:'verified',sequence:4}});
  const html=content({operations:[op]});assert.ok(!html.includes('<img'));assert.ok(html.includes('&lt;img'));assert.ok(html.includes('&quot;synthetic&quot;'));
  assert.ok(html.includes('中央で実機の動作を独立に確認したものではありません'));assert.ok(html.includes('元への復帰を分け'));
  const excerpt=content({excerpts:[{...profile(),excerpt_transfer_id:value}]});assert.ok(!excerpt.includes('<img'));assert.ok(excerpt.includes('&lt;img'));
});

// Exercise the actual browser script with a synthetic DOM and transport; no server or network is started.
const source=readFileSync(new URL('../fleet/console.js',import.meta.url),'utf8');
const script=source.match(/const script=`([\s\S]*?)`;\n(?:\/\/[^\n]*\n)*function page/)?.[1];
function browser(kind='propose',{outcomes=[],expires=NOW+60000,values={}}={}) {
  let handler,clock=NOW,reset=0;const sent=[],button={disabled:false},output={textContent:''};
  const defaults={propose:{proposal_id:uid(10),operation_id:uid(11),case_id:CASE.case_id,device_id:CASE.device_id,case_epoch:'3',local_consent_epoch:'4',excerpt_transfer_id:uid(3),config_profile_id:'support-poll',from:'60',to:'30',duration_minutes:'5'},
    approve:{approval_id:uid(12),operation_id:uid(11),intent_hash:'a'.repeat(64)},revoke:{revoke_id:uid(13),operation_id:uid(11)}};
  const inputs={...(defaults[kind]??{alias:'Synthetic'}),...values};
  const fields=Object.fromEntries(Object.keys(inputs).map(k=>[k,{disabled:false}]));
  const form={dataset:{api:PREFIX+'/admin/v1/support/configurations/operations/'+kind,support:'true',...(kind?{configuration:kind,configExpiresAt:String(expires)}:{})},values:inputs,
    querySelector:()=>button,querySelectorAll:()=>Object.values(fields),reset:()=>{reset++;}};
  class FormData {constructor(f){this.values=Object.entries(f.values).filter(([k])=>!fields[k]?.disabled);}[Symbol.iterator](){return this.values[Symbol.iterator]();}}
  class Clock extends Date {static now(){return clock;}}
  const document={addEventListener:(_name,fn)=>{handler=fn;},getElementById:()=>output,querySelector:()=>({content:'synthetic-csrf'})};
  const fetch=async(path,options)=>{sent.push({path,...options});const result=outcomes[sent.length-1]??{status:200};if(result.error)throw new Error('SYNTHETIC_RESPONSE_LOSS');return {ok:result.status>=200&&result.status<300,status:result.status,json:async()=>result.body??{schema_version:`sdc.support.config-${kind}-response.v1`,operation:{state:'proposed',state_revision:0,slot_held:true,integrity_hold:false,cleanup_requested:false}}};};
  assert.equal(typeof script,'string');vm.runInNewContext(script,{document,FormData,fetch,Date:Clock});
  return {form,fields,button,output,sent,submit:()=>handler({target:form,preventDefault(){}}),advance:ms=>{clock+=ms;},resets:()=>reset};
}

test('R4c2 Console explicit retry keeps exactly the first raw body IDs and CSRF without creating another change',async()=>{
  const b=browser('propose',{outcomes:[{error:true},{status:200}]});await b.submit();
  assert.match(b.output.textContent,/結果が不明/);assert.equal(b.button.disabled,false);assert.ok(Object.values(b.fields).every(f=>f.disabled));
  b.form.values.to='60';b.form.values.duration_minutes='30';await b.submit();
  assert.equal(b.sent.length,2);assert.equal(b.sent[0].body,b.sent[1].body);assert.equal(b.button.disabled,true);assert.equal(b.resets(),0);
  const body=JSON.parse(b.sent[0].body);assert.deepEqual(body.changes,[{key:'poll_interval_seconds',from:60,to:30}]);assert.equal(body.duration_ms,300000);assert.equal(body.proposal_id,uid(10));assert.equal(body.operation_id,uid(11));assert.equal(body.csrf,'synthetic-csrf');
  for(const key of ['from','to','duration_minutes','base_revision'])assert.ok(!Object.hasOwn(body,key));
  assert.equal(b.sent[0].redirect,'error');assert.equal(b.sent[0].credentials,'same-origin');assert.ok(!b.output.textContent.includes('適用成功しました'));
});

test('R4c2 Console stops on scope or ID conflict expiry and its fourth unknown attempt',async()=>{
  for(const status of [403,409]) {
    const b=browser('approve',{outcomes:[{status,body:{code:'SCOPE_DENIED'}}],values:{approval_id:uid(12),intent_hash:'a'.repeat(64)}});await b.submit();await b.submit();assert.equal(b.sent.length,1);assert.equal(b.button.disabled,true);
  }
  const expired=browser('propose',{expires:NOW});await expired.submit();assert.equal(expired.sent.length,0);
  const later=browser('propose',{outcomes:[{error:true}]});await later.submit();later.advance(60000);await later.submit();assert.equal(later.sent.length,1);
  const unknown=browser('propose',{outcomes:Array(4).fill({error:true})});for(let i=0;i<5;i++)await unknown.submit();assert.equal(unknown.sent.length,4);assert.equal(unknown.button.disabled,true);
});

test('R4c2 Console rejects an untyped form value before sending while ordinary forms retain their reset behavior',async()=>{
  for(const values of [{from:'30',to:'30'},{from:'31'},{duration_minutes:'1.5'},{duration_minutes:'31'}]) {
    const b=browser('propose',{values});await b.submit();assert.equal(b.sent.length,0);assert.equal(b.button.disabled,false);assert.match(b.output.textContent,/1〜30分の整数/);
  }
  const ordinary=browser('',{values:{alias:'Synthetic'}});await ordinary.submit();assert.equal(ordinary.sent.length,1);assert.equal(ordinary.resets(),1);assert.equal(ordinary.button.disabled,false);
});
