import { createPlatformLogObserver, reportPlatformFailure } from './diagnostics/platform-logs.js';
import { HttpError, readJSON, exactFields, digest } from '../src/security.js';
import { FleetRepository } from './repository.js';
import { boundary, scope, response, uuid } from './crypto.js';
import { accessIdentity, verifiedAccessIdentity, csrfToken, verifyCSRF } from './access.js';
import { CONSENT, CUSTOMER_CONSENT } from './ingest.js';
import { inventoryView, setInventoryPolicy, INVENTORY_CONSENT } from './inventory.js';
import { telemetryView, telemetryEnabled } from './telemetry.js';
import { historyView, ongoingGap, HISTORY_DAYS, ONLINE_MS } from './history.js';
import { normalizeAliases } from './intelligence.js';
import { adminScopeGuard, fleetHealthGuard, lookupMembership, adminReadGuard } from './tenancy.js';
import { requestTenantStop } from './retention.js';
import { healthGrantView, healthGrantMutation, HEALTH_GRANT_DURATIONS } from './health-grants.js';
import { setNotificationPolicy, NOTIFICATION_CONSENT } from './notifications.js';
import { supportAdminMutation } from './support/broker.js';
import { autoAdminMutation, contractResponse } from './releases/auto/broker.js';
import { AutoRepository } from './releases/auto/repository.js';
import { activePolicy, stageEvaluation, stageSkippable, pilotMinimumException } from './releases/auto/rollout.js';
import { caseGuard, readCase } from './support/cases.js';
import { readOperations } from './support/operations.js';
import { SUPPORT_CONSENT, DIAGNOSTIC_IDS, PURPOSE_CODES, actorRef } from './support/contracts.js';
import { readConsoleWebObservations } from './web/observer.js';
import { provisionAdminMutation, readProvisionConsole } from './provision.js';
import { diagnosticsAdminMutation } from './diagnostics/broker.js';
import { readDiagnosticConsents, readDiagnosticEvents } from './diagnostics/events.js';
import { readCaseArtifacts } from './diagnostics/artifacts.js';
import { transferPolicy } from './support/transfer-state.js';
import { releaseAdminMutation, readReleaseJSON } from './releases/wire.js';
import { RECOMMENDATION_CODES } from './support/transfer-payloads.js';
import { readConfigConsole } from './support/config-console.js';
import { releaseApplyAdminMutation } from './releases/apply.js';
import { shell, pill, panel, kpiRow, table, statusBar, meter, activityChart, heatmap, eventRiver, vitalStrip, vitalGlyph, stateBars, entityHeader, tabs, factGroups, arrange, statusBanner, filterBox, attentionList, featureFlags, facts, deviceCards, icon, note, tileGrid, miniBar, timeStrip } from './console-ui.js';
import { kevRemediationProposals } from './remediation.js';
import { auditIntegrityView } from './audit-integrity.js';

export const escapeHTML=v=>String(v??'未取得').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;');
export function freshness(contact,now) { return contact===null?'never_seen':now-contact<=ONLINE_MS?'online':now-contact<=86400000?'stale':'offline'; }
export const jst=ms=>typeof ms!=='number'?'未取得':new Date(ms).toLocaleString('ja-JP',{timeZone:'Asia/Tokyo',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false})+' JST';
const LABELS={online:'オンライン',stale:'遅延',offline:'オフライン',never_seen:'未接続',unknown:'不明',pending:'承認待ち',active:'有効',suspended:'停止',revoked:'失効',running:'稼働中',stopped:'停止中',ok:'正常',skewed:'ずれあり',future:'未来時刻',old:'古い観測',clock_untrusted:'時計未確認',out_of_order:'順序逆転',issued:'コード発行済み',claimed:'Mac登録済み・承認待ち',admin_approved:'管理者承認済み・Mac同意待ち'};
export const label=v=>v==null?'未取得':LABELS[v]??String(v);
// 経過を先に読ませ、絶対時刻(JST)はtitleと後置に残す。未来の時刻(期限など)には使わない。
const ago=(ms,now)=>{if(typeof ms!=='number')return '未取得';const d=now-ms;return d<0?jst(ms):d<60000?'1分以内':d<3600000?`${Math.floor(d/60000)}分前`:d<86400000?`${Math.floor(d/3600000)}時間前`:`${Math.floor(d/86400000)}日前`;};
const when=(ms,now)=>typeof ms!=='number'||ms>now?jst(ms):{html:`<time datetime="${new Date(ms).toISOString()}" title="${escapeHTML(jst(ms))}">${ago(ms,now)}</time> <span class="meta">${escapeHTML(jst(ms).slice(5,16))}</span>`};
const whenCell=(ms,now)=>{const w=when(ms,now);return typeof w==='string'?{text:w,sort:ms??0}:{...w,sort:ms};};
const remaining=(ms,now)=>{const d=ms-now;return d<3600000?`残り${Math.max(1,Math.floor(d/60000))}分`:d<86400000?`残り${Math.floor(d/3600000)}時間`:`残り${Math.floor(d/86400000)}日`;};
const short=v=>typeof v==='string'&&/^[0-9a-f]{40}$/.test(v)?v.slice(0,12):v;
const cveAliases=f=>normalizeAliases(f.source_id,Array.isArray(f.aliases)?f.aliases:[]).filter(v=>/^CVE-\d{4}-\d{4,19}$/.test(v)).join(', ')||'未取得';
const kevStatus=f=>f.kev_health!=='fresh'?'不明（情報源: '+(f.kev_health??'unavailable')+'）':f.known_exploited===true?'あり':f.known_exploited===false?'当該カタログに記載なし':'不明';
export function deviceView(row,now) {
  let snapshot=null;try{snapshot=row.snapshot?JSON.parse(row.snapshot):null;}catch{}
  return {device_id:row.device_id,alias:row.alias,registration:row.state,communication:freshness(row.last_contact_at,now),last_contact_at:row.last_contact_at,
    last_observed_at:row.last_observed_at,last_reported_at:row.last_reported_at??null,observation:row.observation_status&&row.observation_status!=='normal'?row.observation_status:row.last_observed_at===null?'unknown':freshness(row.last_observed_at,now),
    process:snapshot?.runtime?.mcs_process??'unknown',runtime_mode:snapshot?.runtime?.mode??'unknown',clock_status:row.last_clock_status??'unknown',
    installed_commit:snapshot?.installed?.mcs_commit??null,loaded_commit:snapshot?.runtime?.loaded_commit??null,
    python_version:snapshot?.installed?.python_version??null,macos_version:snapshot?.installed?.macos_version??null,connector_version:snapshot?.connector_version??null,
    sequence:row.highest_sequence??0,dropped_events:snapshot?.dropped_events??null,created_at:row.created_at??null};
}
const DEVICE_FIELDS=[['alias','別名'],['registration','登録'],['communication','通信'],['last_contact_at','最終接続'],['observation','観測'],['last_observed_at','最新の正常観測（端末）'],['last_reported_at','最新の報告（端末）'],['clock_status','時計'],['process','MCSプロセス'],['runtime_mode','実行モード'],['installed_commit','配備版'],['loaded_commit','実行中の版'],['python_version','Python'],['macos_version','macOS'],['connector_version','Connector'],['sequence','最大送信番号'],['dropped_events','破棄した遷移記録'],['created_at','登録日時'],['device_id','端末ID']];
// Reserved status tones for table pills; anything unlisted (unknown, never_seen) stays neutral rather than looking healthy.
const STATUS_TONES={registration:{active:'good',pending:'warning',suspended:'critical',revoked:'critical'},communication:{online:'good',stale:'warning',offline:'critical'},process:{running:'good',stopped:'critical'},clock_status:{ok:'good',skewed:'warning'}};
// Shared by the self and customer overviews: an active device needing a person, and the human-readable reasons.
const needsAttention=v=>v.registration==='active'&&(v.communication!=='online'||!['normal','online','unknown'].includes(v.observation)||v.clock_status!=='ok'||v.process!=='running');
const attentionReasons=v=>[v.communication!=='online'&&`通信 ${LABELS[v.communication]??v.communication}`,v.process!=='running'&&`プロセス ${LABELS[v.process]??v.process??'未取得'}`,v.clock_status!=='ok'&&`時計 ${LABELS[v.clock_status]??v.clock_status??'未取得'}`,!['normal','online','unknown'].includes(v.observation)&&`観測 ${LABELS[v.observation]??v.observation}`].filter(Boolean);
const script=`document.addEventListener('change',e=>{if(e.target.id!=='diagnostic-severity')return;const rows=document.querySelectorAll('[data-diagnostic-severity]');let count=0;for(const row of rows){row.hidden=!!e.target.value&&row.dataset.diagnosticSeverity!==e.target.value;if(!row.hidden)count++;}document.getElementById('diagnostic-filter-count').textContent=count+'件を表示';});const configRequests=new WeakMap();const rolloutSubmit=async form=>{const output=document.getElementById('result'),button=form.querySelector('button');button.disabled=true;output.textContent='確認中…';const d=form.dataset,act=d.rollout,hex=()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),b=>b.toString(16).padStart(2,'0')).join(''),post=async(route,body)=>{const r=await fetch(route,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({...body,csrf:document.querySelector('meta[name="csrf"]').content}),redirect:'error',credentials:'same-origin'});const j=await r.json();if(!r.ok)throw Object.assign(new Error(j.code||'ERROR'),{code:j.code});return j;};try{let pv=null;if(act!=='pause'){pv=await post('/admin/v3/mcs/rollouts/preview',{schema_version:'mcs.rollout-preview-request.v3',request_id:crypto.randomUUID(),request_nonce:hex(),rollout_id:d.rolloutId,action:act,target_stage:d.stage||null,assignment_ids:[]});}const rc=await post(d.api,{schema_version:'mcs.rollout-action-request.v3',action_id:crypto.randomUUID(),request_nonce:hex(),rollout_id:d.rolloutId,action:act,expected_revision:Number(d.rev),expected_health_revision:Number(d.hrev),expected_authorization_epoch:Number(d.epoch),preview_sha256:pv?pv.evaluation_sha256:null,target_stage:d.stage||null,assignment_ids:[],reason_code:d.reason});output.textContent='受理しました。status='+rc.status+' stage='+rc.stage+' revision='+rc.revision+' epoch='+rc.authorization_epoch;setTimeout(()=>location.reload(),800);}catch(e){output.textContent='拒否または結果不明: '+(e.code||e.message)+'。再表示して状態を照合してください。';button.disabled=false;}};const canon=v=>{if(v===null)return 'null';if(typeof v==='string')return JSON.stringify(v);if(typeof v==='boolean'||typeof v==='number')return String(v);if(Array.isArray(v))return '['+v.map(canon).join(',')+']';return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canon(v[k])).join(',')+'}';};const sha256hex=async text=>{const buf=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));return Array.from(new Uint8Array(buf),b=>b.toString(16).padStart(2,'0')).join('');};const autoSubmit=async form=>{const output=document.getElementById('result'),button=form.querySelector('button[type=submit],button');button.disabled=true;output.textContent='確認中…';const kind=form.dataset.auto,hex=()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),b=>b.toString(16).padStart(2,'0')).join(''),post=async(route,body)=>{const r=await fetch(route,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({...body,csrf:document.querySelector('meta[name="csrf"]').content}),redirect:'error',credentials:'same-origin'});const j=await r.json();if(!r.ok)throw Object.assign(new Error(j.code||'ERROR'),{code:j.code});return j;};try{if(kind==='policy-approve'||kind==='policy-revoke'){let policy;try{policy=kind==='policy-approve'?JSON.parse(form.policy_json.value):JSON.parse(form.dataset.policy);}catch(e){output.textContent='JSONの構文を確認してください。';button.disabled=false;return;}if(!policy||typeof policy!=='object'||Array.isArray(policy)||typeof policy.policy_revision!=='number'){output.textContent='policy文書にpolicy_revisionがありません。';button.disabled=false;return;}const action=kind==='policy-approve'?'approve':'revoke',expected=action==='approve'?policy.policy_revision-1:Number(form.dataset.revision);const pv=await post('/admin/v3/mcs/policies/preview',{schema_version:'mcs.policy-preview-request.v3',request_id:crypto.randomUUID(),request_nonce:hex(),action,policy,expected_policy_revision:expected});const psha=await sha256hex(canon(pv));const rc=await post(form.dataset.api,{schema_version:'mcs.policy-action-request.v3',request_id:crypto.randomUUID(),request_nonce:hex(),preview_id:pv.preview_id,preview_sha256:psha,action,policy_id:pv.policy.policy_id,policy_sha256:pv.policy_sha256,expected_policy_revision:pv.expected_policy_revision,reason_code:action==='approve'?'POLICY_APPROVED':'POLICY_REVOKED'});output.textContent='policy '+rc.policy_id.slice(0,8)+' rev '+rc.policy_revision+': '+rc.status;setTimeout(()=>location.reload(),900);return;}if(kind==='enroll-propose'){const devSel=form.querySelector('[data-auto-device]'),polSel=form.querySelector('[data-auto-policy]'),dopt=devSel.selectedOptions[0],popt=polSel.selectedOptions[0];if(!dopt||!popt){output.textContent='対象端末とpolicyを選んでください。';button.disabled=false;return;}const scope=JSON.parse(dopt.dataset.scope);const hm=v=>{const m=/^(\\d{2}):(\\d{2})$/.exec(v);return m?Number(m[1])*60+Number(m[2]):null;};const ws=hm(form.win_start.value),we=hm(form.win_end.value);if(ws===null||we===null||we<=ws){output.textContent='保守窓の開始・終了時刻を確認してください。';button.disabled=false;return;}const windows=[];for(let i=0;i<7;i++){if(form['wd'+i].checked)windows.push({weekday:i,start_minute:ws,end_minute:we});}if(!windows.length){output.textContent='保守窓の曜日を1つ以上選んでください。';button.disabled=false;return;}const expires=new Date(form.consent_expires.value).getTime();if(!Number.isFinite(expires)){output.textContent='同意の期限を入力してください。';button.disabled=false;return;}const body={schema_version:'mcs.enrollment-proposal-request.v3',request_id:crypto.randomUUID(),request_nonce:hex(),proposal_id:crypto.randomUUID(),scope,profile_sha256:dopt.dataset.profile,rollout_policy_id:popt.value,rollout_policy_sha256:popt.dataset.sha,expected_enrollment_revision:Number(dopt.dataset.revision),timezone:form.timezone.value,windows,max_prepare_seconds:Number(form.max_prepare_seconds.value),max_prepare_attempts_24h:Number(form.max_prepare_attempts_24h.value),max_prepare_seconds_24h:Number(form.max_prepare_seconds_24h.value),early_adopter:form.early_adopter.checked,consent_expires_at:expires};const rc=await post(form.dataset.api,body);output.textContent='提案を受け付けました。proposal '+rc.proposal_id.slice(0,8)+'。5分以内にMac側で確認が必要です。';setTimeout(()=>location.reload(),1200);return;}if(kind==='publication'){const rc=await post(form.dataset.api,{action_id:crypto.randomUUID()});output.textContent='publicationを更新しました。'+(rc.suspended===true?'停止しています。':'供用中です。');setTimeout(()=>location.reload(),900);return;}if(kind==='acceptance'){let acceptance;try{acceptance=JSON.parse(form.acceptance_json.value);}catch(e){output.textContent='JSONの構文を確認してください。';button.disabled=false;return;}const rc=await post(form.dataset.api,{request_id:crypto.randomUUID(),acceptance});output.textContent='受入票を登録しました。acceptance '+rc.acceptance_id.slice(0,8)+(rc.replayed?'（登録済みの同一票）':'')+'。';setTimeout(()=>location.reload(),900);return;}if(kind==='rollout-create'){const pubSel=form.querySelector('[data-create-publication]'),polSel=form.querySelector('[data-create-policy]'),pubOpt=pubSel.selectedOptions[0],polOpt=polSel.selectedOptions[0];if(!pubOpt||!polOpt){output.textContent='publicationとpolicyを選んでください。';button.disabled=false;return;}const pilots=form.pilot_tenants.value.split(',').map(v=>v.trim()).filter(Boolean);const body={schema_version:'mcs.rollout-create-request.v3',request_id:crypto.randomUUID(),request_nonce:hex(),rollout_id:crypto.randomUUID(),product_scope:JSON.parse(pubOpt.dataset.scope),publication_id:pubOpt.value,policy_id:polOpt.value,policy_sha256:polOpt.dataset.sha,expected_policy_revision:Number(polOpt.dataset.revision),pilot_tenants:pilots};const rc=await post(form.dataset.api,body);output.textContent='rolloutを作成しました。'+rc.rollout_id.slice(0,8)+'（draft）。self stageの有効化はrollout画面で行います。';setTimeout(()=>{location.href='/rollouts/'+rc.rollout_id;},1200);return;}output.textContent='不明な操作です。';button.disabled=false;}catch(e){output.textContent='拒否または結果不明: '+(e.code||e.message)+'。再表示して状態を照合してください。';button.disabled=false;}};document.addEventListener('submit',async e=>{const form=e.target;if(!form.dataset.api)return;e.preventDefault();if(form.dataset.auto){autoSubmit(form);return;}if(form.dataset.rollout){rolloutSubmit(form);return;}const output=document.getElementById('result');const button=form.querySelector('button');button.disabled=true;let configState=null;output.textContent='保存中…';try{const b=Object.fromEntries(new FormData(form));if(form.dataset.inventory){b.public_packages=b.public_packages.split(',').map(v=>v.trim()).filter(Boolean);b.enabled=b.enabled==='true';}if(form.dataset.stop){b.return_delete_ref=null;b.delete_after=null;}if(form.dataset.notification)b.enabled=b.enabled==='true';if(form.dataset.support){for(const k of ['case_epoch','local_consent_epoch','service_revision'])if(k in b)b[k]=Number(b[k]);for(const k of ['enabled','customer_confirmed','causal_evidence_supported'])if(k in b)b[k]=b[k]==='true';for(const k of ['diagnostic_ids','permissions'])if(k in b)b[k]=b[k].split(',').filter(Boolean);}if(form.dataset.provision){if('expected_generation'in b)b.expected_generation=Number(b.expected_generation);for(const k of ['device_id','expected_provision_id'])if(b[k]==='')b[k]=null;const selected=form.querySelector('[data-provision-enrollment]');if(selected)b.device_id=selected.selectedOptions[0]?.dataset.device||null;}if(form.dataset.diagnostics){for(const k of ['expires_at','case_epoch','local_consent_epoch','artifact_size'])if(k in b)b[k]=Number(b[k]);}if(form.dataset.support&&'content'in b){b.content=form.dataset.transferSummary?JSON.stringify({schema_version:'sdc.support.review-summary.v1',case_id:b.case_id,findings:[],recommendations:[b.recommendation]}):null;delete b.recommendation;}if(form.dataset.configuration==='propose'&&!configRequests.has(form)){const from=Number(b.from),to=Number(b.to),minutes=Number(b.duration_minutes);if(![30,60].includes(from)||![30,60].includes(to)||from===to||!Number.isInteger(minutes)||minutes<1||minutes>30){output.textContent='変更前後は30秒と60秒、期間は1〜30分の整数で指定してください。';return;}b.changes=[{key:'poll_interval_seconds',from,to}];b.duration_ms=minutes*60000;delete b.from;delete b.to;delete b.duration_minutes;}b.csrf=document.querySelector('meta[name="csrf"]').content;if(form.dataset.configuration){configState=configRequests.get(form);if(!configState){configState={raw:JSON.stringify(b),attempts:0,stopped:false,deadline:Number(form.dataset.configExpiresAt??Infinity)};configRequests.set(form,configState);}if(configState.stopped||configState.attempts>=4||Date.now()>=configState.deadline){configState.stopped=true;output.textContent='この要求の再送は停止しています。案件を再表示して保存済みの状態を照合してください。';return;}configState.attempts++;for(const field of form.querySelectorAll('input,select'))field.disabled=true;}const r=await fetch(form.dataset.api,{method:'POST',headers:{'Content-Type':'application/json'},body:configState?.raw??JSON.stringify(b),redirect:'error',credentials:'same-origin'});const data=await r.json();if(!r.ok){if(configState&&[400,401,403,409,413,415].includes(r.status))configState.stopped=true;output.textContent=data.code==='CSRF_DENIED'?'送信の有効期限が切れました。画面を再読込してやり直してください。':'保存できませんでした。'+data.code+'。現在の状態を再確認してください。';output.scrollIntoView({block:'nearest'});return;}if(configState){if(data.schema_version!=='sdc.support.config-'+form.dataset.configuration+'-response.v1'||!data.operation||!Number.isSafeInteger(data.operation.state_revision))throw new Error();configState.stopped=true;output.textContent={propose:'変更案を保存しました。再表示して個別に承認します。',approve:'承認を保存しました。次はMacでの変更同意です。',revoke:'新しい実行許可を停止しました。'}[form.dataset.configuration];return;}if(form.dataset.transferArtifact){output.textContent=JSON.stringify(data,null,2);return;}if(form.dataset.diagnostics){output.textContent=data.deletion?'削除の記録: '+data.deletion.deletion_id:data.consent?'同意世代: '+data.consent.consent_epoch+'。状態: '+(data.consent.active?'有効':'停止・期限切れ')+'。Mac側の別の同意も必要です。':data.approval?'資料ID: '+data.approval.artifact_id+'。個別承認を記録しました。':'状態を照合しました。';return;}if(form.dataset.provision){const box=document.getElementById('provision-bundle'),link=document.getElementById('provision-download');if(box&&link){if(link.dataset.blob)URL.revokeObjectURL(link.dataset.blob);box.value=data.bundle?JSON.stringify(data.bundle):'';box.hidden=!data.bundle;link.hidden=!data.bundle;if(data.bundle){link.href=URL.createObjectURL(new Blob([box.value],{type:'application/json'}));link.dataset.blob=link.href;}}output.textContent=data.bundle?'対象とSHA-256を現地担当者と照合してください。 '+(data.bundle_hash||data.status.bundle_hash):'現在の状態: '+(data.status?.state||'取消済み');return;}output.textContent=data.token?'登録コード（15分・1回限り）。Macの '+(form.dataset.api.startsWith('/tenants/')?'mcs connect --customer':'mcs connect')+' へ入力してください。 '+data.token:data.code==='stop_recorded'?'停止を受け付けました。受付ID: '+data.stop_id+'。接続と資格情報は停止済みです。':'保存しました。再表示して現在の状態を確認してください。';form.reset();}catch{output.textContent=configState?'結果が不明です。再送する場合はこの同じ画面のボタンで、保存した同じID・内容だけを最大3回まで送ります。別の案を作る前に案件の履歴を照合してください。':'結果が不明です。再送の前に一覧と監査を確認してください。';}finally{button.disabled=Boolean(configState&&(configState.stopped||configState.attempts>=4));}});`;
// ui: {env,active} picks the highlighted nav entry and shows optional entries only when their feature flag is on.
function page(title,content,csrf,nonce,prefix='',{env={},active='',updatedAt='',portfolio=false,self=false}={}) {
  // provisioningはlegacySelf専用(顧客scopeでは常に403)のため顧客ナビには出さない。
  const flags={support:env.SUPPORT_ENABLED==='true',web:env.WEB_ENABLED==='true',provision:env.PROVISION_ENABLED==='true'&&!prefix,rollout:env.MCS_ROLLOUT_ENABLED==='true'&&!prefix,auto:env.MCS_AUTO_ENABLED==='true'&&!prefix,customer:env.CUSTOMER_ENABLED==='true',access:env.CUSTOMER_ENABLED==='true'&&(portfolio?self:!prefix),portfolio,self};
  return new Response(shell({title,content,csrf,nonce,prefix,active,flags,script,updatedAt}),{headers:{'content-type':'text/html;charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff','referrer-policy':'no-referrer','strict-transport-security':'max-age=31536000','cross-origin-opener-policy':'same-origin','cross-origin-resource-policy':'same-origin','permissions-policy':'camera=(), microphone=(), geolocation=(), payment=(), usb=()','content-security-policy':`default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`}});
}
const form=(api,inputs,label,danger=false)=>`<form data-api="${api}">${inputs}<button type="submit"${danger?' class="danger"':''}>${label}</button></form>`;
const hidden=(name,value)=>`<input type="hidden" name="${name}" value="${escapeHTML(value)}">`;
const diagnosticForm=(prefix,route,inputs,title,danger=false)=>`<form data-diagnostics="true" data-api="${prefix}/admin/v1/diagnostics/${route}">${inputs}<button type="submit"${danger?' class="danger"':''}>${title}</button></form>`;
const actions=forms=>forms.length?`<div class="actions">${forms.join('')}</div>`:'';
const CASE_TONES={open:'info',closed:'good',expired:'neutral',canceled:'neutral'};
async function diagnosticsPage(env,s,repo,identity,device,now,prefix='') {
  const body={device_id:device};
  const [consentView,eventView]=await Promise.all([readDiagnosticConsents(body,env,s,repo,identity),readDiagnosticEvents(body,env,s,repo,identity)]);
  let manage=false;
  try{manage=['operator_owner','tenant_admin'].includes(await lookupMembership(repo.db,s,identity,env,{permission:'support.operate',device}));}catch(error){if(error.status!==403)throw error;}
  let content=`${deviceHub(env,prefix,device,'diagnostics')}<p class="meta">端末ID <code>${escapeHTML(device)}</code> · 環境 ${escapeHTML(s.environment)} · 保持 本文7日・記録180日</p><h2>診断送信の同意</h2>`;
  const active=consentView.consents.find(c=>c.active);
  content+=active?`<p>${pill('good',`有効な同意世代 ${escapeHTML(active.consent_epoch)}`)} 期限 ${escapeHTML(jst(active.expires_at))}</p>`:`<p>${pill('neutral','同意なし')}</p>`;
  const forms=[];
  if(manage){
    const expiry=now+86400000;
    forms.push(diagnosticForm(prefix,'consents/grant',hidden('consent_id',crypto.randomUUID())+hidden('device_id',device)+hidden('expires_at',expiry)+`<p>期限 ${escapeHTML(jst(expiry))}（24時間）。Macでも確認が必要です。</p><label><input type="checkbox" required> 収集項目・対象・保持期間を確認しました</label>`,'診断送信を許可する'));
    if(active)forms.push(diagnosticForm(prefix,'consents/revoke',hidden('revocation_id',crypto.randomUUID())+hidden('consent_id',active.consent_id),'新規の診断送信を停止する'));
    forms.push(diagnosticForm(prefix,'events/delete',hidden('deletion_id',crypto.randomUUID())+hidden('device_id',device)+'<label><input type="checkbox" required> 対象と削除範囲を確認しました</label>','診断本文を削除する',true));
  }
  forms.push(diagnosticForm(prefix,'events/deletion','<label>削除受付ID <input name="deletion_id" pattern="[0-9a-f-]{36}" required autocomplete="off"></label>','削除の記録を照合する'));
  content+=actions(forms);
  content+='<h2>受領・欠落の記録</h2>'+table({caption:'受領の記録（最新100バッチ）',columns:[{label:'バッチID'},{label:'本文状態'},{label:'部分取得'},{label:'欠落',num:true},{label:'受領時刻'}],rows:eventView.batches.map(b=>[b.batch_id,b.content_state,b.partial?'あり':'なし',b.dropped_events,jst(b.accepted_at)]),empty:'受領の記録はありません。'});
  const severityTone={critical:'critical',error:'critical',warning:'warning',info:'info'};
  content+='<h2>固定診断イベント</h2><p><label for="diagnostic-severity">重大度で絞り込む</label> <select id="diagnostic-severity"><option value="">すべて</option><option value="info">info</option><option value="warning">warning</option><option value="error">error</option><option value="critical">critical</option></select> <span id="diagnostic-filter-count" role="status" aria-live="polite">'+eventView.events.length+'件を表示</span> <span class="meta">最大500件</span></p><div class="scroll"><table><thead><tr><th>時刻</th><th>component</th><th>stage</th><th>code</th><th>severity</th><th>回数</th></tr></thead><tbody>'+eventView.events.map(e=>`<tr data-diagnostic-severity="${escapeHTML(e.severity)}">${[jst(e.bucket_start),e.component,e.stage,e.code].map(v=>`<td>${escapeHTML(v)}</td>`).join('')}<td>${pill(severityTone[e.severity]??'neutral',e.severity)}</td><td>${escapeHTML(e.count)}</td></tr>`).join('')+'</tbody></table></div>';
  return page('固定診断イベント',content,await csrfToken(env,identity,now,s.tenant),crypto.randomUUID(),prefix,{env,active:'devices',updatedAt:jst(now)});
}
const TELEMETRY_SECTION_LABELS=[['hardware','ハードウェア'],['operations','稼働状態'],['host','ホスト資源'],['logs','ログ'],['mcs','MCS健全性'],['llm','ローカルLLM'],['errors','エラー集計'],['performance','容量・性能'],['jobs','ジョブ滞留'],['extraction','抽出カバレッジ'],['release','版・実行環境']];
const TELEMETRY_TONE_RANK={critical:3,warning:2,info:1,neutral:1,good:0};
const TELEMETRY_STATE_TEXT={critical:'要対応',warning:'注意',info:'情報',neutral:'不明',good:'正常'};
const TELEMETRY_FRESH_MS=2*3600000,TELEMETRY_LATE_MS=26*3600000,TELEMETRY_QUEUE_STALLED_SECONDS=6*3600;
const extractionRatio=x=>Number.isFinite(x?.current)&&Number.isFinite(x?.eligible)&&x.eligible>0?Math.round(x.current/x.eligible*1000)/10:undefined;
const telemetrySectionNames=sections=>TELEMETRY_SECTION_LABELS.filter(([key])=>sections?.[key]).map(([,label])=>label);
const telemetryHealthTone=value=>value==='failed'?'critical':value==='degraded'?'warning':value==='ok'?'good':'neutral';
const stalledQueueNames=j=>[['semantic',j?.semantic_pending,j?.semantic_oldest_age_seconds],['extract QC',j?.extract_qc_pending,j?.extract_qc_oldest_age_seconds],['通知',j?.notification_pending_cards,j?.notification_oldest_pending_age_seconds]]
  .filter(([,pending,age])=>(pending??0)>0&&(age??0)>=TELEMETRY_QUEUE_STALLED_SECONDS).map(([name])=>name);
const telemetryAgeText=ms=>fmtSeconds(Math.floor(Math.max(0,ms)/1000));
function telemetryVitals(sections,receivedAt,now){
  if(!sections)return [['受信','neutral','未受信'],['error','neutral','未受信'],['容量','neutral','未受信'],['queue','neutral','未受信'],['MCS','neutral','未受信'],['LLM','neutral','未受信']];
  const age=typeof receivedAt==='number'?now-receivedAt:null,stalled=stalledQueueNames(sections.jobs);
  return [
    ['受信',age===null?'neutral':age<=TELEMETRY_FRESH_MS?'good':age<=TELEMETRY_LATE_MS?'warning':'critical',age===null?'未取得':telemetryAgeText(age)],
    ['error',(sections.errors?.total??0)>0?'warning':'good',`${sections.errors?.total??0}件`],
    ['容量',(sections.performance?.disk_free_mb??Infinity)<10240?'critical':'good',Number.isFinite(sections.performance?.disk_free_mb)?`空き${sections.performance.disk_free_mb}MB`:'未取得'],
    ['queue',stalled.length?'warning':'good',stalled.length?`滞留: ${stalled.join('、')}`:'滞留なし'],
    ['MCS',telemetryHealthTone(sections.mcs?.health_overall),sections.mcs?.health_overall??'未取得'],
    ['LLM',telemetryHealthTone(sections.llm?.health),sections.llm?.health??'未取得'],
  ];
}
const telemetryWorst=vitals=>vitals.reduce((worst,[,t])=>TELEMETRY_TONE_RANK[t]>TELEMETRY_TONE_RANK[worst]?t:worst,'good');
function telemetrySignals(s,latest,now){
  const items=[],age=now-latest.received_at,stalled=stalledQueueNames(s.jobs);
  if(age>TELEMETRY_LATE_MS)items.push({tone:'warning',status:'遅延',title:'telemetry受信',detail:`最終受信から${telemetryAgeText(age)}。26時間を超えています`,href:'#latest'});
  if((s.errors?.total??0)>0)items.push({tone:'warning',status:'error',title:'エラー集計',detail:`直近窓で ${s.errors.total} 件`,href:'#errors'});
  if((s.performance?.disk_free_mb??Infinity)<10240)items.push({tone:'critical',status:'disk',title:'ディスク空き',detail:`空き ${s.performance.disk_free_mb}MB。10GiB未満です`,href:'#performance'});
  if(stalled.length)items.push({tone:'warning',status:'queue',title:'ジョブ滞留',detail:`6時間以上の待機: ${stalled.join('、')}`,href:'#jobs'});
  if(s.mcs?.health_overall==='failed')items.push({tone:'critical',status:'mcs',title:'MCS健全性',detail:'failed と報告されています',href:'#mcs'});
  else if(s.mcs?.health_overall==='degraded')items.push({tone:'warning',status:'mcs',title:'MCS健全性',detail:'degraded と報告されています',href:'#mcs'});
  if(['failed','session_expired'].includes(s.mcs?.run_status))items.push({tone:'warning',status:'run',title:'MCS実行状態',detail:`${s.mcs.run_status} と報告されています`,href:'#mcs'});
  if(s.llm?.health==='failed')items.push({tone:'critical',status:'llm',title:'ローカルLLM',detail:'failed と報告されています',href:'#llm'});
  else if(s.llm?.health==='degraded')items.push({tone:'warning',status:'llm',title:'ローカルLLM',detail:'degraded と報告されています',href:'#llm'});
  if(s.release?.installed_commit&&s.release?.loaded_commit&&s.release.installed_commit!==s.release.loaded_commit)items.push({tone:'info',status:'version',title:'配備版と実行中の版',detail:'commitが一致していません',href:'#release'});
  return items;
}
// 端末telemetryの表示。受信済みsectionだけを出し、未受信を正常と表示しない。推移は保持中の受信履歴(最大20件)から作る。
function telemetryContent(hub,v,now){
  const latest=v.latest,s=latest?.sections??{};
  const pick=(o,labels,fmt={})=>labels.filter(([k])=>o[k]!==undefined).map(([k,l])=>[l,fmt[k]?fmt[k](o[k]):o[k]]);
  let content=hub;
  if(!latest)content+='<p class="empty">テレメトリは未受信です。</p>';
  else {
    const history=[...v.reports].reverse(),series=(section,key)=>history.map(r=>r.sections?.[section]?.[key]).filter(Number.isFinite);
    const metricTile=(label,value,unit,toneValue,icon,values=[])=>({label,value,unit,icon,tone:toneValue,hint:values.length>1?`直近 ${values.length} 件`:'',trend:values.length>1?{values,label:`${label}の推移`}:null});
    const tile=(section,key,label,unit,tone,icon)=>{const value=s[section]?.[key];if(value===undefined)return null;return metricTile(label,value,unit,tone(value),icon,series(section,key));};
    const kpis=[
      tile('errors','total',`エラー（直近${s.errors?.window_seconds??'—'}秒）`,'件',n=>n?'warning':'good','alert'),
      tile('jobs','semantic_pending','semantic待機','件',()=>'info','queue'),
      tile('jobs','notification_unsettled_attempts','通知未確定','件',n=>n?'warning':'good','bell'),
      tile('host','mem_free_pct','メモリ空き','%',()=>'info','cpu'),
    ].filter(Boolean);
    const diskFree=s.performance?.disk_free_mb;
    if(Number.isFinite(diskFree))kpis.splice(1,0,metricTile('ディスク空き',Math.round(diskFree/1024*10)/10,'GiB',diskFree<10240?'critical':'info','disk',series('performance','disk_free_mb').map(v=>Math.round(v/1024*10)/10)));
    const slots=s.llm;
    if(Number.isFinite(slots?.slots_busy))kpis.push(metricTile('LLM slot',Number.isFinite(slots.slots_total)?`${slots.slots_busy}/${slots.slots_total}`:slots.slots_busy,'','info','cpu',series('llm','slots_busy')));
    const ratio=extractionRatio(s.extraction),ratioSeries=history.map(r=>extractionRatio(r.sections?.extraction)).filter(Number.isFinite);
    if(ratio!==undefined)kpis.push(metricTile('抽出カバレッジ',ratio,'%','info','chart',ratioSeries));
    const present=telemetrySectionNames(s),absent=TELEMETRY_SECTION_LABELS.filter(([key])=>!s[key]).map(([,label])=>label);
    const summary=panel('最新レポートの整理',`<div class="grid-2"><div><h3>固定条件での確認事項</h3>${attentionList(telemetrySignals(s,latest,now),'error・容量・滞留・実行状態の確認事項はありません。')}</div><div><h3>報告の範囲</h3>${facts([['reportに含まれる項目',`${present.length}/${TELEMETRY_SECTION_LABELS.length}`],['含まれる項目',present.join('、')||'なし'],['含まれない項目',absent.join('、')||'なし']])}</div></div>`,{id:'summary',icon:'pulse'});
    const execution=[panel('最新レポート',facts([['レポートID',codeCell(latest.report_id)],['sequence',latest.sequence],['観測（Mac）',when(latest.observed_at,now)],['受信（中央）',when(latest.received_at,now)]]),{id:'latest',icon:'pulse'})],resources=[],processing=[];
    if(s.operations){const o=s.operations;execution.push(panel('稼働状態',facts(pick(o,[['uptime_seconds','稼働時間'],['boot_id','起動ID']],{uptime_seconds:fmtSeconds,boot_id:codeCell}))
      +(o.services?.length?table({caption:'サービス',columns:[{label:'サービス'},{label:'状態'}],rows:o.services.map(x=>[x.name,{html:pill(STATUS_TONES.process[x.state]??'neutral',x.state)}]),empty:'サービスの報告はありません。'}):''),{id:'operations',icon:'clock'}));}
    if(s.mcs){const m=s.mcs;execution.push(panel('MCS健全性',facts(pick(m,[['health_overall','健全性'],['run_status','実行状態'],['backup_state','バックアップ状態'],['last_ok_age_seconds','最後の正常観測からの経過']],{last_ok_age_seconds:fmtSeconds}))
      +(m.state_reasons?.length?`<p>状態理由: ${m.state_reasons.map(x=>`<code>${escapeHTML(x)}</code>`).join(' ')}</p>`:''),{id:'mcs',icon:'shield'}));}
    if(s.llm){const l=s.llm,slotMeter=Number.isFinite(l.slots_total)&&l.slots_total>0&&Number.isFinite(l.slots_busy)?meter({label:'slot使用',used:l.slots_busy,limit:l.slots_total,unit:'件'}):'';
      execution.push(panel('ローカルLLM',facts(pick(l,[['health','状態'],['slots_total','slot総数'],['slots_busy','slot使用中'],['down_for_seconds','停止からの経過']],{down_for_seconds:fmtSeconds}))+slotMeter,{id:'llm',icon:'cpu'}));}
    if(s.release)execution.push(panel('版・実行環境',facts(pick(s.release,[['runtime_mode','実行モード'],['installed_commit','配備版（commit）'],['loaded_commit','実行中の版（commit）'],['python_version','Python'],['macos_version','macOS']],{installed_commit:codeCell,loaded_commit:codeCell})),{id:'release',icon:'tag'}));
    if(s.hardware){const h=s.hardware,disk=Number.isFinite(h.disk_total_bytes)&&Number.isFinite(h.disk_free_bytes);
      resources.push(panel('ハードウェア',facts(pick(h,[['chip','CPU'],['model','機種'],['memory_bytes','メモリ'],['os_name','OS'],['os_version','OSバージョン'],['disk_total_bytes','ディスク総量'],['disk_free_bytes','ディスク空き']],{memory_bytes:fmtBytes,disk_total_bytes:fmtBytes,disk_free_bytes:fmtBytes}))
        +(disk?meter({label:'ディスク使用量',used:Math.round((h.disk_total_bytes-h.disk_free_bytes)/1073741824),limit:Math.round(h.disk_total_bytes/1073741824),unit:'GiB'}):''),{id:'hardware',icon:'cpu'}));}
    if(s.host){const h=s.host,memoryUse=Number.isFinite(h.mem_free_pct)?Math.round((100-h.mem_free_pct)*10)/10:undefined,swap=Number.isFinite(h.swap_total_mb)&&h.swap_total_mb>0&&Number.isFinite(h.swap_used_mb);
      resources.push(panel('ホスト資源',facts(pick(h,[['cpu_count','CPUコア数'],['load1','load平均（1分）'],['load5','load平均（5分）'],['load15','load平均（15分）'],['mem_total_bytes','メモリ総量'],['mem_free_pct','メモリ空き'],['swap_used_mb','swap使用（MB）'],['swap_total_mb','swap総量（MB）']],{mem_total_bytes:fmtBytes,mem_free_pct:v=>`${v}%`}))
        +(memoryUse!==undefined?meter({label:'メモリ使用',used:memoryUse,limit:100,unit:'%'}):'')
        +(swap?meter({label:'swap使用',used:h.swap_used_mb,limit:h.swap_total_mb,unit:'MB'}):''),{id:'host',icon:'cpu'}));}
    if(s.performance)resources.push(panel('容量・性能カウンタ',facts(pick(s.performance,[['disk_free_mb','ディスク空き（MB）'],['ledger_bytes','ledgerサイズ'],['ledger_free_bytes','ledger空きページ'],['ledger_wal_bytes','ledger WAL'],['snapshot_age_s','snapshot経過'],['manual_backup_bytes','手動backup']],{ledger_bytes:fmtBytes,ledger_free_bytes:fmtBytes,ledger_wal_bytes:fmtBytes,manual_backup_bytes:fmtBytes,snapshot_age_s:fmtSeconds})),{id:'performance',icon:'disk'}));
    if(s.errors){const e=s.errors;processing.push(panel(`エラー集計（直近${e.window_seconds}秒）`,`<p>合計 ${escapeHTML(e.total)} 件${e.truncated?` / source集計省略 ${escapeHTML(e.truncated)} 件`:''}</p>${stateBars({key:'errors',title:'event別の回数',unit:'回',items:e.by_source.map(x=>({label:x.source,value:x.count})),empty:'error/criticalイベントはありません。'})}`,{id:'errors',icon:'alert'}));}
    if(s.jobs){const j=s.jobs,queues=[['semantic_pending','semantic待機'],['extract_qc_pending','extract QC待機'],['notification_pending_cards','通知カード待機'],['notification_queued_renders','通知render待機'],['notification_unknown_renders','通知render不明'],['notification_unsettled_attempts','通知未確定attempt']].filter(([k])=>j[k]!==undefined);
      processing.push(panel('ジョブ滞留',stateBars({key:'jobs',title:'待機中の件数',items:queues.map(([k,l])=>({label:l,value:j[k]})),empty:'待機中のジョブはありません。'})
        +facts(pick(j,[['semantic_oldest_age_seconds','semantic最長待機'],['extract_qc_oldest_age_seconds','extract QC最長待機'],['notification_oldest_pending_age_seconds','通知カード最長待機']],{semantic_oldest_age_seconds:fmtSeconds,extract_qc_oldest_age_seconds:fmtSeconds,notification_oldest_pending_age_seconds:fmtSeconds})),{id:'jobs',icon:'queue'}));}
    if(s.extraction){const x=s.extraction,coverageMeter=ratio!==undefined?meter({label:'抽出カバレッジ',used:x.current,limit:x.eligible,unit:'件'}):'';
      processing.push(panel('抽出世代カバレッジ',facts([...pick(x,[['current','現行世代で抽出済み'],['eligible','抽出対象'],['poison_gated','poison gateで保留']]),...(ratio!==undefined?[['現行世代のカバレッジ',`${ratio}%`]]:[])])+coverageMeter,{id:'extraction',icon:'chart'}));}
    const groups=[['実行状態',execution],['リソース',resources],['処理状況',processing]].filter(([,items])=>items.length);
    content+=`${kpis.length?`<div class="telemetry-kpis">${kpiRow(kpis)}</div>`:''}${summary}<div class="flow">${groups.map(([title,items])=>`<h2 class="flow-heading">${escapeHTML(title)}</h2>${items.join('')}`).join('')}</div>`;
    if(s.logs){const l=s.logs,tones={critical:'critical',error:'critical',warning:'warning',info:'info'};
      // messageは契約上任意だが現行senderは送らない。1件でもあれば列を出し、無ければ列ごと省略する
      // (常に「—」だけの列は観測価値がなく、 sender が要約を送る将来の契約能力も損なわない)。
      const hasMsg=l.entries.some(e=>e.message!==undefined);
      content+=panel(`ログ（直近${l.window_seconds}秒の窓 / 欠落${l.dropped??0}件）`,`${filterBox({target:'telemetry-logs',label:'ログを絞り込み',placeholder:hasMsg?'重大度・送信元・内容':'重大度・送信元'})}${table({caption:'ログ',id:'telemetry-logs',sortable:true,columns:[{label:'時刻'},{label:'重大度'},{label:'送信元'},...(hasMsg?[{label:'内容'}]:[])],rows:l.entries.map(e=>[{text:jst(e.at),sort:e.at},{html:pill(tones[e.level]??'neutral',e.level),sort:e.level},e.source,...(hasMsg?[e.message??'—']:[])]),empty:'この窓のログ項目はありません。'})}`,{id:'logs'});}
  }
  content+=panel('受信履歴（最新20件）',table({caption:'受信履歴',sortable:true,columns:[{label:'レポートID'},{label:'sequence',num:true},{label:'観測'},{label:'受信'},{label:'項目'}],rows:v.reports.map(r=>[codeCell(r.report_id.slice(0,8)),r.sequence,{text:jst(r.observed_at),sort:r.observed_at},{text:jst(r.received_at),sort:r.received_at},telemetrySectionNames(r.sections).join('、')||'なし']),empty:'履歴はありません。'}),{id:'reports'});
  return content;
}
async function telemetryFleetPanel(env,s,repo,devices,now,prefix='',readGuard=null) {
  if(!telemetryEnabled(env))return '';
  const rows=devices.length?await repo.rows(s.tenant,`SELECT t.device_id,t.received_at,t.report_id,t.sections FROM device_telemetry_reports t
    JOIN devices d ON d.tenant_id=t.tenant_id AND d.device_id=t.device_id
    JOIN (SELECT device_id,MAX(received_at) AS latest FROM device_telemetry_reports WHERE tenant_id=? GROUP BY device_id) x
      ON x.device_id=t.device_id AND x.latest=t.received_at WHERE t.tenant_id=?${readGuard?` AND (${readGuard.sql})`:''}`,[s.tenant,...(readGuard?.args??[])]):[];
  const byDevice=new Map();
  for(const row of rows) {
    const current=byDevice.get(row.device_id);
    if(current&&(current.received_at>row.received_at||current.received_at===row.received_at&&current.report_id>row.report_id))continue;
    try{byDevice.set(row.device_id,{...row,sections:JSON.parse(row.sections)});}catch{}
  }
  const esc=escapeHTML;
  const deviceRows=devices.map(d=>deviceView(d,now)).map(v=>{
    const t=byDevice.get(v.device_id),sections=t?.sections??{},vitals=telemetryVitals(t?.sections??null,t?.received_at??null,now),worst=telemetryWorst(vitals);
    return {v,t,sections,vitals,worst};
  });
  const body=table({caption:'端末別telemetry最新集計',columns:[{label:'状態'},{label:'端末'},{label:'受信'},{label:'error数',num:true},{label:'semantic待機',num:true},{label:'通知未確定',num:true},{label:'空きMB',num:true},{label:'MCS'},{label:'LLM'},{label:'配備版'}],
    rows:deviceRows.map(({v,t,sections,worst})=>{
      const missing={text:'未受信',sort:0};
      return [{html:pill(worst,TELEMETRY_STATE_TEXT[worst])},{html:`<a href="${esc(prefix)}/devices/${esc(v.device_id)}/telemetry">${esc(v.alias)}</a>`},t?whenCell(t.received_at,now):missing,sections.errors?.total??'—',sections.jobs?.semantic_pending??'—',sections.jobs?.notification_unsettled_attempts??'—',sections.performance?.disk_free_mb??'—',sections.mcs?.health_overall??'未取得',sections.llm?.health??'未取得',short(sections.release?.installed_commit??'—')];
    }),empty:'閲覧できる端末はありません。'});
  const stateCounts={critical:0,warning:0,neutral:0,good:0};
  const vitalItems=deviceRows.filter(({v})=>v.registration==='active').map(({v,t,vitals,worst})=>{
    stateCounts[worst]+=1;
    const problems=vitals.filter(([,tone])=>tone==='critical'||tone==='warning').map(([label,,value])=>`${label}: ${value}`).join(' / ');
    return {href:`${prefix}/devices/${v.device_id}/telemetry`,alias:v.alias,vitals,note:t?(problems||`最新受信 ${ago(t.received_at,now)}`):'telemetry未受信'};
  });
  const stateSummary=statusBar({key:'telemetry-device-state',title:'有効端末のtelemetry状態（最新report）',unit:'台',empty:'有効な端末はありません。',segments:[
    {label:'要対応',value:stateCounts.critical,tone:'critical'},
    {label:'注意',value:stateCounts.warning,tone:'warning'},
    {label:'不明または未受信',value:stateCounts.neutral,tone:'neutral'},
    {label:'確認事項なし',value:stateCounts.good,tone:'good'},
  ]});
  const cutoff=now-24*3600000;
  // 優先reportは同じ1時間窓を重複して報告し得るため、端末×時間では最大値を取ってからfleet合計する。
  // これは実イベント数の厳密な再構築ではなく、重複送信で膨らまない負荷指標である。
  const hourly=devices.length?await repo.rows(s.tenant,`SELECT bucket_start,SUM(max_errors) AS total FROM (
      SELECT m.device_id,m.bucket_start,MAX(m.errors_total) AS max_errors FROM device_telemetry_metrics m
      JOIN devices d ON d.tenant_id=m.tenant_id AND d.device_id=m.device_id
      WHERE m.tenant_id=? AND m.bucket_start>=?${readGuard?` AND (${readGuard.sql})`:''}
      GROUP BY m.device_id,m.bucket_start
    ) GROUP BY bucket_start ORDER BY bucket_start`,[cutoff,...(readGuard?.args??[])]):[];
  const trend=activityChart({key:'telemetry-errors',title:'error/critical負荷指標（直近24時間）',unit:'件',axisNote:'UTC時間',points:hourly.map(r=>({bucket:new Date(r.bucket_start).toISOString().slice(5,13).replace('T',' '),count:r.total??0}))});
  const versionCounts=new Map();
  for(const {t} of deviceRows) {
    if(!t)continue;
    const commit=short(t.sections?.release?.installed_commit)??'未取得';
    versionCounts.set(commit,(versionCounts.get(commit)??0)+1);
  }
  const versions=stateBars({key:'telemetry-versions',title:'配備版の分布（最新report）',unit:'台',items:[...versionCounts.entries()].map(([label,value])=>({label,value})),empty:'版情報はまだありません。'});
  const attention=deviceRows.flatMap(({v,t,sections})=>{
    const items=[],href=`${prefix}/devices/${v.device_id}/telemetry`;
    if(!t||v.registration!=='active')return items;
    if((sections.errors?.total??0)>0)items.push({tone:'warning',status:'error',title:v.alias,detail:`直近窓で ${sections.errors.total} 件`,href});
    if((sections.performance?.disk_free_mb??Infinity)<10240)items.push({tone:'critical',status:'disk',title:v.alias,detail:`空き ${sections.performance.disk_free_mb}MB`,href});
    const stalled=stalledQueueNames(sections.jobs);
    if(stalled.length)items.push({tone:'warning',status:'queue',title:v.alias,detail:`滞留: ${stalled.join('、')}`,href});
    if(sections.mcs?.health_overall==='failed')items.push({tone:'critical',status:'mcs',title:v.alias,detail:'MCS健全性が failed です',href});
    else if(sections.mcs?.health_overall==='degraded')items.push({tone:'warning',status:'mcs',title:v.alias,detail:'MCS健全性が degraded です',href});
    if(sections.llm?.health==='failed')items.push({tone:'critical',status:'llm',title:v.alias,detail:'ローカルLLMが failed です',href});
    else if(sections.llm?.health==='degraded')items.push({tone:'warning',status:'llm',title:v.alias,detail:'ローカルLLMが degraded です',href});
    return items;
  });
  const analytics=`${vitalStrip(vitalItems)}${stateSummary}<div class="grid-2">${trend}${versions}</div>${panel('telemetryで注意が必要な端末',attentionList(attention,'現在はerror・容量・job滞留・実行状態の条件を超えた端末はありません。'),{id:'telemetry-attention',icon:'alert'})}`;
  return panel('テレメトリ集計',analytics+body,{id:'telemetry-summary',icon:'pulse'});
}

async function caseDiagnosticContent(env,s,repo,identity,c,consent,admin,prefix) {
  const view=await readCaseArtifacts({case_id:c.case_id,device_id:c.device_id},env,s,repo,identity);
  let content='<h2>案件別の固定診断資料</h2>';
  for(const a of view.artifacts)content+=`<article><h3>資料 ${escapeHTML(a.artifact_id)}</h3><p>${escapeHTML(a.content_state)} / SHA-256: <code>${escapeHTML(a.artifact_sha256)}</code> / 保持期限: ${escapeHTML(jst(a.content_expires_at))}</p>${a.artifact?`<pre>${escapeHTML(JSON.stringify(a.artifact,null,2))}</pre>`:'<p>本文は取得できません。</p>'}</article>`;
  if(admin&&c.state==='open'&&consent?.active)content+=diagnosticForm(prefix,'case-artifacts/approve',hidden('approval_id',crypto.randomUUID())+hidden('case_id',c.case_id)+hidden('device_id',c.device_id)+hidden('case_epoch',c.case_epoch)+hidden('local_consent_epoch',consent.local_consent_epoch)+'<label>Macに表示された資料ID <input name="artifact_id" pattern="[0-9a-f-]{36}" required autocomplete="off"></label><label>SHA-256 <input name="artifact_sha256" pattern="[0-9a-f]{64}" minlength="64" maxlength="64" required autocomplete="off"></label><label>資料サイズ（bytes） <input name="artifact_size" type="number" min="2" max="16384" required></label><label><input type="checkbox" required> 対象・固定診断の内容・保持期間を確認しました</label>','この資料だけの送信を30分以内で承認する');
  return content;
}

async function supportTransferContent(env,s,repo,identity,c,consent,{admin,operate},prefix) {
  const make=(route,inputs,text,extra='')=>`<form data-support="true" ${extra} data-api="${prefix}/admin/v1/support/transfers/${route}">${inputs}<button type="submit">${text}</button></form>`;
  const view=(await supportAdminMutation('/admin/v1/support/transfers/read',{case_id:c.case_id,device_id:c.device_id},env,s,repo,identity,crypto.randomUUID(),repo.now())).data;
  let text='<h2>送受信データ</h2>';
  const states={prepared:'準備中',receiving:'受信中',staged:'保存後の照合待ち',validated:'検査済み',available:'許可された相手が取得可能',reconciling:'結果照合中',deleted:'削除確認済み'};
  const denials={none:'現在の権限と期限で都度確認',revoked:'新規の取扱いを停止',expired:'期限終了',rejected:'拒否'};
  for(const v of view.transfers) {
    text+=`<article><h3>${escapeHTML(v.direction==='device_to_central'?'端末からの資料':'端末への対応案')}</h3>${facts([['状態',`${states[v.state]} / ${denials[v.deny_reason]}`],['種別',v.payload_schema],['資料ID',codeCell(v.artifact_id)],['転送ID',codeCell(v.transfer_id)],['要求者',codeCell(v.requested_by)],['承認者',codeCell(v.approved_by)],['SHA-256',codeCell(v.sha256)],['サイズ',`${v.size} bytes`],['転送期限',jst(v.expires_at)],['保持期限',jst(v.content_expires_at)]])}`;
    if(admin&&operate&&c.state==='open'&&v.approval_id===null&&v.deny_reason==='none'&&v.expires_at>repo.now())text+=make('approve',hidden('approval_id',crypto.randomUUID())+hidden('transfer_id',v.transfer_id)+hidden('intent_hash',v.intent_hash)+'<label><input type="checkbox" required> この資料の範囲と対象を確認しました</label>','この転送を個別に承認する');
    if(admin&&v.deny_reason==='none')text+=make('revoke',hidden('revoke_id',crypto.randomUUID())+hidden('transfer_id',v.transfer_id),'新規の取扱いを停止する');
    if(v.state==='available'&&v.deny_reason==='none'&&v.content_expires_at>repo.now())text+=make('artifact',hidden('transfer_id',v.transfer_id),'現在の権限で本文を確認する','data-transfer-artifact="true"');
    text+='</article>';
  }
  if(!view.transfers.length)text+='<p>送受信データはありません。</p>';
  if(!operate||c.state!=='open'||!consent?.active)return text;
  let policy;
  try {policy=await transferPolicy(env);}catch {return text+'<p>資料の取扱い設定が未受入のため、新しい転送案は作成できません。</p>';}
  for(const r of policy.registrations) {
    const base=hidden('transfer_id',crypto.randomUUID())+hidden('artifact_id',crypto.randomUUID())+hidden('case_id',c.case_id)+hidden('device_id',c.device_id)+hidden('case_epoch',c.case_epoch)+hidden('local_consent_epoch',consent.local_consent_epoch)+hidden('direction',r.direction)+hidden('data_type',r.data_type)+hidden('payload_schema',r.payload_schema)+hidden('content','');
    if(r.direction==='device_to_central')text+=make('propose',base,`${r.data_type==='config_excerpt'?'安全な設定抜粋':'固定診断レポート'}の回収案を作る`);
    else text+=make('propose',base+`<label>対応案 <select name="recommendation">${RECOMMENDATION_CODES.map(v=>`<option>${v}</option>`).join('')}</select></label>`,'表示専用の対応案を作る','data-transfer-summary="true"');
  }
  return text;
}

export function configContent({view,registered,excerpts},c,consent,{admin,operate},prefix,now) {
  const make=(kind,inputs,label,expires=null)=>`<form data-support="true" data-configuration="${kind}"${expires===null?'':` data-config-expires-at="${escapeHTML(expires)}"`} data-api="${escapeHTML(prefix)}/admin/v1/support/configurations/operations/${kind}">${inputs}<button type="submit">${label}</button></form>`;
  const states={proposed:'変更案',approved:'中央で個別承認済み',queued:'端末への受付待ち',locally_admitted:'端末で受付済み',grant_consumed:'開始許可を発行済み',applying:'適用中',applied:'適用済み',verified:'動作確認済み',failed:'適用失敗',unknown:'適用結果不明',restore_pending:'復帰待ち',restored:'復帰済み',restore_conflict:'復帰時の競合・人の確認が必要',restore_unknown:'復帰結果不明',expired:'期限終了',canceled:'取消済み'};
  const detail=`${prefix}/support/${c.case_id}/${c.device_id}`,held=view.operations.some(v=>v.operation.slot_held||v.operation.integrity_hold);
  let text='<h2>設定の変更提案</h2>';
  if(!registered)text+='<p class="warning">support-pollが未登録のため、新しい変更案と承認はできません。</p>';
  text+='<p><a href="'+escapeHTML(detail)+'">保存済みの状態を再表示</a> <span class="meta">最新20件</span></p>';
  for(const v of view.operations) {
    const o=v.operation,change=v.changes[0],terminal=['restored','restore_conflict','failed','expired','canceled'].includes(o.state),expired=v.effect_expires_at<=now;
    text+=`<article><h3>支援照会間隔の変更</h3><dl><dt>操作ID</dt><dd><code>${escapeHTML(v.operation_id)}</code></dd><dt>設定profile / 基準世代</dt><dd>${escapeHTML(v.config_profile_id)} / ${escapeHTML(v.base_revision)}</dd><dt>変更前 → 変更後</dt><dd>${escapeHTML(change.from)}秒 → ${escapeHTML(change.to)}秒（${escapeHTML(change.key)}）</dd><dt>効果の期限</dt><dd>${escapeHTML(jst(v.effect_expires_at))}${expired?'・期限終了':''}</dd><dt>状態 / 結果世代</dt><dd>${escapeHTML(states[o.state]??o.state)} / ${escapeHTML(o.state_revision)}</dd><dt>解決待ちの枠</dt><dd>${o.slot_held?'保持中':'この操作の枠は解放済み'}</dd><dt>矛盾の保留（integrity hold）</dt><dd>${o.integrity_hold?'あり':'検知記録なし'}</dd><dt>復帰要求（cleanup_requested）</dt><dd>${o.cleanup_requested?'あり':'未要求'}</dd><dt>提案hash</dt><dd><code>${escapeHTML(v.intent_hash)}</code></dd><dt>承認hash</dt><dd><code>${escapeHTML(v.approval_hash)}</code></dd></dl>`;
    if(v.report)text+=`<p>最新報告: ${escapeHTML(v.report.phase)} / ${escapeHTML(v.report.state)} / sequence ${escapeHTML(v.report.sequence)}。報告ID: <code>${escapeHTML(v.report.report_id)}</code></p>`;
    else text+='<p>報告は未取得です。</p>';
    if(o.slot_held&&expired)text+='<p class="warning">期限終了後も復帰が未確認のため、枠を保持しています。</p>';
    if(registered&&admin&&c.state==='open'&&consent?.active&&!o.integrity_hold&&o.state==='proposed'&&!expired)text+=make('approve',hidden('approval_id',crypto.randomUUID())+hidden('operation_id',v.operation_id)+hidden('intent_hash',v.intent_hash)+'<label><input type="checkbox" required> この対象・元の値・変更先・基準世代・絶対期限・復帰条件を確認しました</label>','この設定変更案を個別承認する',Math.min(c.expires_at,consent.expires_at,v.effect_expires_at));
    if(admin&&!terminal&&!o.cleanup_requested)text+=make('revoke',hidden('revoke_id',crypto.randomUUID())+hidden('operation_id',v.operation_id),'新しい実行許可を止め、元receipt条件の復帰を要求する');
    text+='</article>';
  }
  if(!view.operations.length)text+='<p>設定変更の記録はありません。</p>';
  if(!registered||!operate||c.state!=='open'||!consent?.active||held)return text;
  const deadline=Math.min(c.expires_at,consent.expires_at),minutes=Math.min(30,Math.floor((deadline-now)/60000));
  if(minutes<1)return text+'<p>残りの同意期間が1分未満のため、新しい変更案は作成できません。</p>';
  let count=0;
  for(const excerpt of excerpts) {
    if(excerpt.config_profile_id!=='support-poll'||![30,60].includes(excerpt.from)||!Number.isSafeInteger(excerpt.base_revision)||excerpt.base_revision<1||excerpt.expires_at<=now)continue;
    count++;
    text+=`<h3>設定抜粋から変更案を作る</h3><p class="meta">抜粋 <code>${escapeHTML(excerpt.excerpt_transfer_id)}</code> · support-poll · 基準世代: ${escapeHTML(excerpt.base_revision)} · 現在値 ${excerpt.from}秒 · 期限 ${escapeHTML(jst(excerpt.expires_at))}</p>`;
    text+=make('propose',hidden('proposal_id',crypto.randomUUID())+hidden('operation_id',crypto.randomUUID())+hidden('case_id',c.case_id)+hidden('device_id',c.device_id)+hidden('case_epoch',c.case_epoch)+hidden('local_consent_epoch',consent.local_consent_epoch)+hidden('excerpt_transfer_id',excerpt.excerpt_transfer_id)+hidden('config_profile_id','support-poll')+hidden('from',excerpt.from)+`<label>変更先（秒） <select name="to"><option value="${excerpt.from===30?60:30}">${excerpt.from===30?60:30}秒</option></select></label><label>変更する期間（分） <input name="duration_minutes" type="number" min="1" max="${minutes}" step="1" value="${Math.min(5,minutes)}" required></label><p>期限は最長 ${escapeHTML(jst(deadline))} まで。競合時は復帰せず停止します。</p><label><input type="checkbox" required> 対象・元の値と基準世代・変更先・期間・復帰条件を確認しました</label>`,'この1項目の変更案を作る',Math.min(deadline,excerpt.expires_at));
  }
  if(!count)text+='<p>提案に使える検査済みの設定抜粋がありません。</p>';
  return text;
}

/** R5b (self tenant, flag on): stored state only; every action is re-authorized by the handler at commit. */
async function supportReleaseContent(env,s,repo,identity,c,{admin,operate},prefix,now) {
  const form=(kind,inputs,label)=>`<form data-support="true" data-api="${escapeHTML(prefix)}/admin/v1/support/releases/operations/${kind}">${hidden('schema_version','sdc.release.apply-admin.v1')}${inputs}<button type="submit">${label}</button></form>`;
  const states={proposed:'更新案',approved:'中央で個別承認済み',queued:'端末への受付待ち',locally_admitted:'端末で受付済み',grant_consumed:'開始許可を発行済み',running:'適用中',succeeded:'成功',failed:'失敗',unknown:'結果不明',canceled:'取消',expired:'期限切れ',stale:'Trust変更で無効'};
  let text='<h2>リリース更新（自社検証機・既定OFF）</h2>';
  let view;
  try{view=(await releaseApplyAdminMutation('/admin/v1/support/releases/operations/read',{schema_version:'sdc.release.apply-admin.v1',case_id:c.case_id,device_id:c.device_id},env,s,repo,identity,crypto.randomUUID(),now)).data;}
  catch(error){if(error.status>=500)throw error;return text+'<p>表示する権限がありません。</p>';}
  for(const v of view.operations) {
    const o=v.operation;
    text+=`<article><h3>code_seq ${escapeHTML(v.target_code_seq)}</h3><dl><dt>操作ID</dt><dd><code>${escapeHTML(v.operation_id)}</code></dd><dt>release_id</dt><dd><code>${escapeHTML(v.release_id)}</code></dd><dt>実施窓</dt><dd>${escapeHTML(jst(v.window.starts_at))} – ${escapeHTML(jst(v.window.ends_at))}</dd><dt>状態</dt><dd>${escapeHTML(states[o.state]??o.state)}${o.slot_held?'（枠を保持）':''}${o.integrity_hold?'（矛盾によりこの端末の新規操作を停止中）':''}</dd></dl>`;
    text+=v.report?`<p>最新報告: ${escapeHTML(v.report.reported_state)}（採用: ${escapeHTML(v.report.state)}）/ sequence ${escapeHTML(v.report.sequence)}</p>`:'<p>報告は未取得です。</p>';
    if(admin&&c.state==='open'&&o.state==='proposed')text+=form('approve',hidden('approval_id',crypto.randomUUID())+hidden('operation_id',v.operation_id)+hidden('intent_hash',v.intent_hash),'この版・対象・実施窓を個別に承認する');
    if(admin&&['proposed','approved','queued','locally_admitted'].includes(o.state))text+=form('revoke',hidden('revoke_id',crypto.randomUUID())+hidden('operation_id',v.operation_id),'開始許可の前に取り消す');
    text+='</article>';
  }
  if(!view.operations.length)text+='<p>リリース更新の記録はありません。</p>';
  if(!operate||c.state!=='open')return text;
  const reports=(await repo.db.prepare('SELECT report_id,plan_hash,expires_at FROM release_apply_plan_reports p WHERE tenant_id=? AND case_id=? AND device_id=? AND expires_at>? AND NOT EXISTS(SELECT 1 FROM release_apply_operations o WHERE o.tenant_id=p.tenant_id AND o.plan_report_id=p.report_id) ORDER BY created_at DESC LIMIT 5').bind(s.tenant,c.case_id,c.device_id,now).all()).results;
  for(const r of reports)text+=`<p>端末の計画報告 <code>${escapeHTML(r.report_id)}</code>（期限 ${escapeHTML(jst(r.expires_at))}）</p>`+form('propose',hidden('proposal_id',crypto.randomUUID())+hidden('operation_id',crypto.randomUUID())+hidden('plan_report_id',r.report_id),'この計画から更新案を作る');
  return text;
}

async function supportConfigContent(env,s,repo,identity,c,consent,permissions,prefix,now) {
  const current=await readConfigConsole({case_id:c.case_id,device_id:c.device_id},env,s,repo,identity,now);
  return configContent(current,c,consent,permissions,prefix,now);
}

async function provisioningPage(env,s,repo,identity,now,prefix='') {
  const view=await readProvisionConsole(env,s,repo,identity,crypto.randomUUID());
  const csrf=await csrfToken(env,identity,now,s.tenant),nonce=crypto.randomUUID();
  const make=(route,inputs,title)=>`<form data-provision="true" data-api="${prefix}/admin/v1/provisioning/${route}">${inputs}<button type="submit">${title}</button></form>`;
  let content=`<p class="meta">発行元 <code>${escapeHTML(view.issuer_ref)}</code> · ${escapeHTML(s.tenant)} / ${escapeHTML(s.installation)} / ${escapeHTML(s.environment)}</p><p class="meta">Macで作成したroot IDで発行し、対象とSHA-256を現地担当者と照合します。初回監視は先に「登録」でコードを発行します。</p>`;
  for(const profile of view.profiles) {
    const enrollments=view.enrollments.filter(e=>profile.profile_id==='monitor'?e.state==='issued':e.state==='active');
    if(!enrollments.length)continue;
    content+=`<h2>${escapeHTML({monitor:'初回監視',support:'固定診断',restart:'個別再起動',auto:'自動更新'}[profile.profile_id]??profile.profile_id)}の公開設定</h2><p class="meta">接続先 <code>${escapeHTML(profile.origin)}</code></p>`;
    content+=make('issue',hidden('schema_version','sdc.provision.issue.v1')+hidden('issue_id',crypto.randomUUID())+hidden('profile_id',profile.profile_id)+hidden('expected_generation',0)+hidden('expected_provision_id','')+hidden('device_id','')+`<label>対象の登録 <select name="enrollment_id" data-provision-enrollment required>${enrollments.map(e=>`<option value="${escapeHTML(e.enrollment_id)}" data-device="${escapeHTML(e.device_id??'')}">${escapeHTML(e.enrollment_id)}${e.device_id?' / '+escapeHTML(e.device_id):' / 端末登録前'}</option>`).join('')}</select></label><label>Mac側で保存済みのroot ID <input name="root_id" required autocomplete="off" pattern="[0-9a-f-]{36}"></label>`,'初回設定を発行する');
  }
  content+='<h2>発行済み設定（最新100件まで）</h2>'+(view.heads.length?'':'<p class="empty">発行済みの設定はありません。</p>');
  for(const h of view.heads) {
    const refs=hidden('provision_id',h.provision_id)+hidden('root_id',h.root_id);
    content+=`<article><h3>${escapeHTML(h.profile_id)} / 世代 ${h.generation} ${pill(h.state==='active'?'good':'neutral',h.state)}</h3>${facts([['root',codeCell(h.root_id)],['期限',jst(h.expires_at)],['SHA-256',codeCell(h.bundle_hash)]])}`;
    const forms=[];
    forms.push(make('read',hidden('schema_version','sdc.provision.read.v1')+refs,'同じ資料を確認する'));
    if(h.state==='active')forms.push(make('revoke',hidden('schema_version','sdc.provision.revoke.v1')+hidden('revoke_id',crypto.randomUUID())+refs+hidden('bundle_hash',h.bundle_hash)+hidden('expected_generation',h.generation),'この設定を失効する'));
    if(h.profile_id!=='monitor'||view.enrollments.some(e=>e.enrollment_id===h.enrollment_id&&e.state==='active'))forms.push(make('issue',hidden('schema_version','sdc.provision.issue.v1')+hidden('issue_id',crypto.randomUUID())+hidden('root_id',h.root_id)+hidden('profile_id',h.profile_id)+hidden('enrollment_id',h.enrollment_id)+hidden('device_id',h.device_id)+hidden('expected_generation',h.generation)+hidden('expected_provision_id',h.provision_id),'現在世代を確認して再発行する'));
    content+=actions(forms)+'</article>';
  }
  content+='<h2>照合して保存する公開資料</h2><p class="meta">発行すると、ここに資料とSHA-256が表示されます。</p><textarea id="provision-bundle" aria-label="発行した公開設定JSON" readonly rows="12" class="provision-bundle" hidden></textarea><a id="provision-download" download="sdc-provision.json" hidden>照合した公開設定を保存する</a>';
  return page('初回設定の個別配布',content,csrf,nonce,prefix,{env,active:'provisioning',updatedAt:jst(now)});
}
async function webObservationPage(env,s,identity,clock,prefix='') {
  const {asset,observations}=await readConsoleWebObservations(env,s,identity,clock);
  const csrf=await csrfToken(env,identity,clock(),s.tenant),nonce=crypto.randomUUID();
  const sources={application:'アプリケーション',access_edge:'Access edge'};
  const kinds={'app.auth_required':'アプリの認証が必要','app.membership_denied':'アプリの所属権限を拒否','app.permission_denied':'アプリの操作権限を拒否',
    'access.auth_allowed':'Access の認証を許可','access.auth_denied':'Access の認証を拒否','access.auth_unknown':'Access の認証結果が不明'};
  const coverage={unknown:'不明',sampled:'一部',complete:'全件'};
  const two=(text,code)=>({html:`${escapeHTML(text)}<br><code>${escapeHTML(code)}</code>`,sort:code});
  const rows=observations.map(({observation:o,receipt:r})=>[two(sources[o.source_kind]??o.source_kind,o.source_kind),two(kinds[o.kind]??o.kind,o.code),o.route_class,two(coverage[o.coverage]??o.coverage,o.coverage),{text:jst(o.observed_at),sort:o.observed_at},{text:jst(r.received_at),sort:r.received_at}]);
  // 件数は表示中(閲覧許可・保持期限内の最新100件)の内訳で、全体の発生件数ではない。
  const byKind=Object.keys(kinds).map(k=>({label:kinds[k],value:observations.filter(({observation:o})=>o.kind===k).length,unit:'件',tone:'info'})).filter(k=>k.value);
  return page('Web認証・権限の観測',`${byKind.length?kpiRow(byKind):''}
<h2>監視対象</h2>${facts([['顧客 / 接続先 / 環境',`${s.tenant} / ${s.installation} / ${s.environment}`],['アプリ / 認証境界',`${asset.app_id} / ${asset.boundary_id}`],['登録ホスト',asset.host],['資産ID',codeCell(asset.asset_id)]])}
<h2>観測一覧（最新100件）</h2>${rows.length?filterBox({target:'web-observations',label:'観測を絞り込み',placeholder:'観測元・結果コード・経路'}):''}${table({caption:`現在閲覧できる観測 ${observations.length} 件（最新100件まで）`,label:'Web観測一覧',className:'web-observations',id:'web-observations',sortable:true,
  columns:[{label:'観測元'},{label:'観測結果（固定コード）'},{label:'経路分類'},{label:'取得範囲（coverage）'},{label:'観測時刻（送信元）'},{label:'受信時刻（中央）'}],rows,empty:'表示できる観測はありません。'})}`,csrf,nonce,prefix,{env,active:'web',updatedAt:jst(clock())});
}
async function supportPage(env,s,repo,identity,path,now,prefix='') {
  if(env.SUPPORT_ENABLED!=='true')throw new HttpError(403,'SCOPE_DENIED');
  const match=/^\/support(?:\/([0-9a-f-]{36})\/([0-9a-f-]{36}))?$/.exec(path);
  if(!match)throw new HttpError(400,'UNKNOWN_ROUTE');
  const csrf=await csrfToken(env,identity,now,s.tenant),nonce=crypto.randomUUID();
  const makeForm=(route,inputs,text)=>`<form data-support="true" data-api="${prefix}/admin/v1/support/${route}">${inputs}<button type="submit">${text}</button></form>`;
  const isAdmin=async device=>{try{return ['tenant_admin','operator_owner'].includes(await lookupMembership(repo.db,s,identity,env,{permission:'support.operate',device}));}catch(error){if(error.status===403)return false;throw error;}};
  if(!match[1]) {
    try{await lookupMembership(repo.db,s,identity,env,{permission:'support.read',resourceAlias:'d'});}
    catch(error){if(error.status!==403)throw error;await lookupMembership(repo.db,s,identity,env,{permission:'support.read'});}
    const permission=adminScopeGuard(env,s,identity,{permission:'support.read',resourceAlias:'d'});
    const devices=await repo.rows(s.tenant,`SELECT d.device_id,d.alias FROM devices d WHERE d.tenant_id=? AND d.state='active' AND (${permission.sql}) ORDER BY d.created_at LIMIT 100`,permission.args);
    const candidates=await repo.rows(s.tenant,`SELECT c.case_id,c.device_id,c.state,c.purpose_code,c.expires_at FROM support_cases c JOIN devices d ON d.tenant_id=c.tenant_id AND d.device_id=c.device_id WHERE c.tenant_id=? AND (${permission.sql}) ORDER BY c.created_at DESC LIMIT 100`,permission.args);
    const cases=[];
    for(const c of candidates){const g=caseGuard(env,s,{caseId:c.case_id,deviceId:c.device_id,actor:identity,permission:'case.read'});if(await repo.db.prepare('SELECT 1 AS permitted WHERE '+g.sql).bind(...g.args).first())cases.push(c);}
    const caseState=c=>c.state==='open'&&c.expires_at<=now?'expired':c.state;
    let content='<h2>案件一覧</h2>';
    content+=table({caption:`案件（${cases.length}件）`,id:'cases',sortable:true,columns:[{label:'目的'},{label:'案件ID'},{label:'状態'}],rows:cases.map(c=>[c.purpose_code,{html:`<a href="${prefix}/support/${c.case_id}/${c.device_id}"><code>${escapeHTML(c.case_id)}</code></a>`,sort:c.case_id},{html:pill(CASE_TONES[caseState(c)]??'neutral',caseState(c)),sort:caseState(c)}]),empty:'閲覧できる案件はありません。'});
    const operable=[];
    for(const d of devices){try{await lookupMembership(repo.db,s,identity,env,{permission:'support.operate',device:d.device_id});operable.push(d);}catch(error){if(error.status!==403)throw error;}}
    if(operable.length)content+='<h2>案件を開く</h2>'+makeForm('cases/open',hidden('case_id',crypto.randomUUID())+hidden('product','hermes-mcs')+`<label>対象端末 <select name="device_id">${operable.map(d=>`<option value="${d.device_id}">${escapeHTML(d.alias)}</option>`).join('')}</select></label><label>目的 <select name="purpose_code">${PURPOSE_CODES.map(code=>`<option>${code}</option>`).join('')}</select></label>`,'案件を開く');
    if(operable.length&&(await Promise.all(operable.map(v=>isAdmin(v.device_id)))).some(Boolean))content+='<h2>案件の担当者を指定</h2><p class="meta">自分の担当者参照 <code>'+await actorRef(identity)+'</code></p>'+makeForm('cases/assign',hidden('assignment_id',crypto.randomUUID())+'<label>案件ID <input name="case_id" required></label><label>案件世代 <input name="case_epoch" type="number" min="1" required></label><label>担当者参照 <input name="assignee_ref" required></label><label>権限 <select name="permissions"><option value="case.read">閲覧</option><option value="case.read,case.operate">閲覧と診断要求</option></select></label>'+hidden('enabled','true'),'担当を許可する');
    return page('サポート案件',content,csrf,nonce,prefix,{env,active:'support',updatedAt:jst(now)});
  }
  const request={case_id:match[1],device_id:match[2]},detail=(await readCase(request,env,s,repo,identity)).data;
  const operationView=(await readOperations(request,env,s,repo,identity)).data,operations=operationView.operations,c=detail.case;
  const caseState=c.state==='open'&&c.expires_at<=now?'expired':c.state;
  let content=`${entityHeader({title:c.purpose_code,pills:[[CASE_TONES[caseState]??'neutral',caseState],[c.customer_confirmed?'good':'neutral',c.customer_confirmed?'顧客確認済み':'顧客未確認']],meta:{html:`案件ID <code>${escapeHTML(c.case_id)}</code> · <a href="${prefix}/support">案件一覧</a>`}})}<h2>概要</h2>${facts([['対象',`${c.tenant} / ${c.installation} / ${c.environment}`],['端末',codeCell(c.device_id)],['同意の期限',jst(c.expires_at)]])}`;
  const base=hidden('case_id',c.case_id)+hidden('case_epoch',c.case_epoch),admin=await isAdmin(c.device_id);
  if(c.state==='open'&&admin)content+='<h2>顧客同意</h2>'+'<p class="meta">承認後、案件IDをMacへ渡して端末側でも同意します（30分以内）。</p>'+makeForm('cases/consent',base+hidden('consent_id',crypto.randomUUID())+hidden('consent_revision',SUPPORT_CONSENT)+`<label>診断項目 <select name="diagnostic_ids">${DIAGNOSTIC_IDS.map(d=>`<option>${escapeHTML(d)}</option>`).join('')}</select></label><label>Macで確認する同意世代 <input name="local_consent_epoch" type="number" min="${(detail.consent?.local_consent_epoch??0)+1}" required></label>`,'この範囲の支援に同意する');
  let operate=false;
  try{const g=caseGuard(env,s,{caseId:c.case_id,deviceId:c.device_id,actor:identity,permission:'case.operate'});operate=Boolean(await repo.db.prepare('SELECT 1 AS permitted WHERE '+g.sql).bind(...g.args).first());}catch(error){if(error.status!==403)throw error;}
  if(operate&&detail.consent?.active)content+='<h2>診断要求</h2>'+makeForm('operations/propose',base+hidden('operation_id',crypto.randomUUID())+hidden('device_id',c.device_id)+hidden('local_consent_epoch',detail.consent.local_consent_epoch)+`<label>固定診断 <select name="diagnostic_id">${detail.consent.diagnostic_ids.map(d=>`<option>${escapeHTML(d)}</option>`).join('')}</select></label>`,'診断案を作る');
  if(env.DIAGNOSTICS_ENABLED==='true'&&c.state==='open')content+=await caseDiagnosticContent(env,s,repo,identity,c,detail.consent,admin,prefix);
  if(env.SUPPORT_TRANSFER_ENABLED==='true')content+=await supportTransferContent(env,s,repo,identity,c,detail.consent,{admin,operate},prefix);
  content+=await supportConfigContent(env,s,repo,identity,c,detail.consent,{admin,operate},prefix,now);
  if(env.RELEASE_APPLY_ENABLED==='true'&&s.tenant==='self')content+=await supportReleaseContent(env,s,repo,identity,c,{admin,operate},prefix,now);
  if(operations.length)content+='<h2>診断・履歴</h2>';
  for(const o of operations){content+=`<article><h3>${escapeHTML(o.diagnostic_id)}</h3><p>操作ID: ${escapeHTML(o.operation_id)}</p><p>状態: ${escapeHTML(o.state)}。結果世代: ${escapeHTML(o.state_revision)}。期限: ${escapeHTML(jst(o.expires_at))}</p>${o.diagnostic?`<pre>${escapeHTML(JSON.stringify(o.diagnostic,null,2))}</pre>`:'<p>取得済みの診断結果はありません。</p>'}`;
    if(admin&&o.state==='proposed'&&c.state==='open')content+=makeForm('operations/approve',hidden('operation_id',o.operation_id)+hidden('approval_id',crypto.randomUUID())+hidden('intent_hash',o.intent_hash),'診断を個別承認する');
    content+='</article>';}
  const history=operationView.history;
  const restartRead=caseGuard(env,s,{caseId:c.case_id,deviceId:c.device_id,actor:identity,permission:'case.read'});
  const registrations=await repo.rows(s.tenant,`SELECT * FROM support_restart_registrations WHERE tenant_id=? AND device_id=? AND installation_id=? AND environment=? AND (${restartRead.sql}) ORDER BY service_revision DESC LIMIT 1`,[c.device_id,s.installation,s.environment,...restartRead.args]);
  const registration=registrations[0],restartBase=hidden('case_id',c.case_id)+hidden('device_id',c.device_id);
  content+='<h2>サービスの再起動</h2>'+'<p class="meta">新しい収集・通知・コマンド受付を止め、最大10分待って強制終了します。中央とMacの両方で承認します。</p>';
  if(admin&&c.state==='open'&&detail.consent?.active){
    if(registration?.state==='active')content+=`<p>${pill('good','サービス登録済み')} 期限 ${escapeHTML(jst(registration.expires_at))}</p>`+makeForm('restarts/services/revoke',restartBase+hidden('revocation_id',crypto.randomUUID())+hidden('service_revision',registration.service_revision),'このサービスへの新しい再起動許可を止める');
    else content+=makeForm('restarts/services/register',restartBase+hidden('registration_id',crypto.randomUUID())+hidden('service_revision',(registration?.service_revision??0)+1)+'<label>終了から次の起動までの証拠を製品が提供できますか <select name="causal_evidence_supported"><option value="false">未確認（結果は不明を維持）</option><option value="true">製品の担当者と確認済み</option></select></label>','案件の期限内で対象サービスを登録する');
  }
  const inspections=await repo.rows(s.tenant,`SELECT inspection_id,context,created_at FROM support_restart_inspections WHERE tenant_id=? AND device_id=? AND case_id=? AND expires_at>(unixepoch()*1000) AND (${restartRead.sql}) ORDER BY created_at DESC LIMIT 20`,[c.device_id,c.case_id,...restartRead.args]);
  if(operate&&detail.consent?.active&&inspections.length)content+=makeForm('restarts/operations/propose',hidden('operation_id',crypto.randomUUID())+'<label>Macで確認した再起動対象 <select name="inspection_id">'+inspections.map(v=>{try{const b=JSON.parse(v.context);return `<option value="${escapeHTML(v.inspection_id)}">${escapeHTML(jst(v.created_at))} · 稼働世代 ${escapeHTML(b.params.expected_runtime_generation)}</option>`;}catch{return `<option value="${escapeHTML(v.inspection_id)}">${escapeHTML(jst(v.created_at))} · 取得不可</option>`;}}).join('')+'</select></label>','再起動案を作る');
  const restarts=await repo.rows(s.tenant,`SELECT o.*,CASE WHEN r.expires_at>(unixepoch()*1000) THEN r.result ELSE NULL END AS restart_result FROM support_restart_operations o LEFT JOIN support_restart_results r ON r.tenant_id=o.tenant_id AND r.operation_id=o.operation_id WHERE o.tenant_id=? AND o.device_id=? AND o.case_id=? AND (${restartRead.sql}) ORDER BY o.created_at DESC LIMIT 20`,[c.device_id,c.case_id,...restartRead.args]);
  for(const o of restarts){let b=null;try{b=JSON.parse(o.intent);}catch{}content+=`<article><h3>MCS standalone の再起動</h3><p>Macの個別承認で指定する操作ID: <code>${escapeHTML(o.operation_id)}</code></p>${b?`<p>稼働世代: ${escapeHTML(b.params.expected_runtime_generation)}。期限: ${escapeHTML(jst(o.expires_at))}</p><p>状態: ${escapeHTML(o.state)}。結果世代: ${escapeHTML(o.state_revision)}</p><p>対象と影響: ${escapeHTML(b.params.service_id)} / ${escapeHTML(b.params.effects_profile)}</p>`:'<p>保存済みの操作内容を読み取れません。他の履歴は参照できます。</p>'}`;
    if(admin&&c.state==='open'&&o.state==='proposed')content+='<p class="meta">上記の稼働世代を一度だけ再起動します。Macでの個別承認も必要です。</p>'+makeForm('restarts/operations/approve',hidden('operation_id',o.operation_id)+hidden('approval_id',crypto.randomUUID())+hidden('intent_hash',o.intent_hash),'この再起動を個別承認する');
    let restartResult='<p>技術検証結果は未取得です。</p>';if(o.restart_result)try{restartResult=`<pre>${escapeHTML(JSON.stringify(JSON.parse(o.restart_result),null,2))}</pre>`;}catch{restartResult='<p>技術検証結果の表示に失敗しました。</p>';}content+=restartResult;content+='</article>';
  }
  if(history.length)content+='<h2>送受信と案件の履歴</h2><ul>'+history.map(h=>'<li>'+escapeHTML(jst(h.created_at))+' '+escapeHTML(h.kind)+'</li>').join('')+'</ul>';
  if(c.state==='open'&&(admin||operate))content+='<h2>案件の終了</h2>'+makeForm('cases/close',base+hidden('close_id',crypto.randomUUID())+hidden('state','closed')+(admin?'<label>顧客確認 <select name="customer_confirmed"><option value="false">未確認</option><option value="true">確認済み</option></select></label>':hidden('customer_confirmed','false')),'案件を終了する');
  return page('サポート案件の詳細',content,csrf,nonce,prefix,{env,active:'support',updatedAt:jst(now)});
}
async function adminMutation(path,b,env,s,repo,admin,id,now) {
  if(path==='/admin/v1/notifications/policy')return setNotificationPolicy(b,env,s,repo,admin,id,now);
  if(path==='/admin/v1/inventory/policy')return setInventoryPolicy(b,s,repo,admin,id,now);
  if(path.startsWith('/admin/v1/access/health-grants'))return healthGrantMutation(path,b,env,s,repo,admin,id,now);
  if(path==='/admin/v1/enrollments') {
    exactFields(b,['alias']);
    if(typeof b.alias!=='string'||b.alias.length<1||b.alias.length>40||/[\x00-\x1f\x7f]/.test(b.alias)) throw new HttpError(400,'INVALID_ALIAS');
    const token=btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');
    const enrollment=crypto.randomUUID();
    await repo.commit(s.tenant,id,now,'issued',`EXISTS(SELECT 1 FROM installations WHERE tenant_id=? AND installation_id=? AND environment=?) AND
      (SELECT COUNT(*) FROM enrollments WHERE tenant_id=? AND installation_id=? AND environment=? AND state='issued' AND token_expires_at>$NOW)<4`,[s.tenant,s.installation,s.environment,s.tenant,s.installation,s.environment],[
      [`INSERT INTO enrollments(tenant_id,enrollment_id,installation_id,environment,alias,token_hash,issued_at,token_expires_at,state,consent_revision,realm_epoch) SELECT ?,?,?,?,?,?,$TIME,$TIME+900000,'issued',?,? WHERE $COMMIT`,[s.tenant,enrollment,s.installation,s.environment,b.alias,await digest(token),s.tenant==='self'?CONSENT:CUSTOMER_CONSENT,env.REALM_EPOCH??null]],
    ],{admin,audit:{action:'ENROLLMENT_ISSUED',resource:enrollment}});
    return {status:201,data:{enrollment_id:enrollment,token,expires_at:repo.acceptedAt+900000}};
  }
  if(path==='/admin/v1/enrollments/approve'||path==='/admin/v1/enrollments/reject') {
    const approve=path.endsWith('/approve');exactFields(b,approve?['enrollment_id','fingerprint']:['enrollment_id']);
    if(!uuid(b.enrollment_id)||approve&&(typeof b.fingerprint!=='string'||!/^[0-9a-f]{16}$/.test(b.fingerprint))) throw new HttpError(400,'INVALID_FIELDS');
    const row=await repo.enrollment(s.tenant,b.enrollment_id);
    if(!row||row.environment!==s.environment||row.installation_id!==s.installation) throw new HttpError(403,'SCOPE_DENIED');
    const guard=`EXISTS(SELECT 1 FROM enrollments WHERE tenant_id=? AND enrollment_id=? AND installation_id=? AND environment=? AND realm_epoch IS ? AND state IN ('claimed','admin_approved') AND pending_expires_at>$NOW${approve?' AND substr(fingerprint,1,16)=?':''})`;
    const writes=[[`UPDATE enrollments SET state=? WHERE tenant_id=? AND enrollment_id=? AND $COMMIT`,[approve?'admin_approved':'rejected',s.tenant,row.enrollment_id]]];
    if(!approve)writes.push(["UPDATE devices SET state='revoked',policy_epoch=policy_epoch+1 WHERE tenant_id=? AND device_id=? AND $COMMIT",[s.tenant,row.device_id]],
      ["UPDATE device_credentials SET status='revoked' WHERE tenant_id=? AND device_id=? AND $COMMIT",[s.tenant,row.device_id]]);
    await repo.commit(s.tenant,id,now,approve?'admin_approved':'rejected',guard,[s.tenant,row.enrollment_id,s.installation,s.environment,env.REALM_EPOCH??null,...(approve?[b.fingerprint]:[])],writes,{admin,audit:{action:approve?'ENROLLMENT_APPROVED':'ENROLLMENT_REJECTED',resource:row.enrollment_id}});
    return {status:200,data:{code:approve?'admin_approved':'rejected'}};
  }
  if(path==='/admin/v1/devices/suspend'||path==='/admin/v1/devices/revoke') {
    exactFields(b,['device_id','confirm_device_id']);
    if(!uuid(b.device_id)||b.confirm_device_id!==b.device_id) throw new HttpError(400,'CONFIRMATION_REQUIRED');
    const revoke=path.endsWith('/revoke'),state=revoke?'revoked':'suspended';
    const writes=[[`UPDATE devices SET state=?,policy_epoch=policy_epoch+1 WHERE tenant_id=? AND device_id=? AND state!='revoked' AND $COMMIT`,[state,s.tenant,b.device_id]]];
    if(revoke)writes.push(["UPDATE device_credentials SET status='revoked',expires_at=$TIME WHERE tenant_id=? AND device_id=? AND $COMMIT",[s.tenant,b.device_id]]);
    await repo.commit(s.tenant,id,now,state,`EXISTS(SELECT 1 FROM devices WHERE tenant_id=? AND device_id=? AND installation_id=? AND environment=? AND state IN (${revoke?"'active','suspended','revoked'":"'active','suspended'"}))`,[s.tenant,b.device_id,s.installation,s.environment],writes,{admin,audit:{action:revoke?'DEVICE_REVOKED':'DEVICE_SUSPENDED',resource:b.device_id}});
    return {status:200,data:{code:state}};
  }
  throw new HttpError(400,'UNKNOWN_ROUTE');
}

// Each read rechecks current authority in its primary SELECT, including inventoryView's internal reads.
function guardedRepository(repo,guard) {
  const protectedRepo=Object.create(repo);
  protectedRepo.one=(tenant,sql,args=[])=>repo.one(tenant,`SELECT * FROM (${sql}) permitted WHERE (${guard.sql})`,[...args,...guard.args]);
  protectedRepo.rows=(tenant,sql,args=[])=>repo.rows(tenant,`SELECT * FROM (${sql}) permitted WHERE (${guard.sql})`,[...args,...guard.args]);
  return protectedRepo;
}
const duration=ms=>{const m=Math.max(1,Math.round(ms/60000)),h=Math.floor(m%1440/60);return m<60?`${m}分`:m<1440?`${Math.floor(m/60)}時間${m%60?`${m%60}分`:''}`:`${Math.floor(m/1440)}日${h?`${h}時間`:''}`;};
// 端末の履歴: 接続の途切れを30日の帯で、途切れと状態の変化を新しい順の表で出す。
function historyContent(hub,h,now) {
  const stamp=ms=>jst(ms).slice(5,16),value=v=>label(short(v)),serious=g=>g.open||g.to-g.started_at>86400000;
  const period=g=>`${stamp(g.started_at)} 〜 ${g.open?'継続中':stamp(g.to)}`;
  const ticks=[];for(let t=h.to;t>=h.from;t-=7*86400000)ticks.push({at:t,label:t===h.to?'現在':jst(t).slice(5,10)});
  const changeTone=e=>e.changes.some(c=>c.field==='mcs_process'&&c.to==='stopped')?'critical':e.changes.some(c=>c.field==='mcs_process'&&c.to==='running')?'good':'info';
  const rows=h.events.map(e=>e.kind==='gap'
    ?[whenCell(e.started_at,now),{html:pill(serious(e)?'critical':'warning',e.open?'途切れ（継続中）':'途切れ')},period(e),{text:duration(e.to-e.started_at),sort:e.to-e.started_at}]
    :[whenCell(e.at,now),{html:e.first?pill('neutral','記録開始'):pill(changeTone(e),e.changes.map(c=>c.label).join('・'))},e.first?'':e.changes.map(c=>`${c.label}: ${value(c.from)} → ${value(c.to)}`).join(' / '),{text:'',sort:0}]);
  const rate=h.availability===null?{value:'未接続',unit:'',tone:'neutral'}:{value:(h.availability*100).toFixed(h.availability>=.9995?0:1),unit:'%',tone:h.availability>=.995?'good':h.availability>=.95?'warning':'critical'};
  return `${hub}${kpiRow([{label:`接続率（${h.to-h.from>=86400000?`${Math.floor((h.to-h.from)/86400000)}日`:`${Math.max(1,Math.floor((h.to-h.from)/3600000))}時間`}）`,...rate,icon:'signal'},{label:'途切れ',value:h.gapCount,unit:'回',tone:h.gapCount?'warning':'good',icon:'alert'},
    {label:'途切れの合計',value:h.downMs?duration(h.downMs):'0分',tone:h.downMs?'warning':'good',icon:'clock'},{label:'最長の途切れ',value:h.longestMs?duration(h.longestMs):'0分',tone:h.longestMs>86400000?'critical':h.longestMs?'warning':'good',icon:'clock'}])}
${panel('接続の推移',timeStrip({key:'uptime',title:`接続の途切れ（${jst(h.from).slice(5,10)}〜現在）`,from:h.from,to:h.to,ticks,spans:h.gaps.map(g=>({from:g.from,to:g.to,tone:serious(g)?'critical':'warning',label:`${period(g)}（${duration(g.to-g.started_at)}）`}))}),{id:'uptime',icon:'signal'})}
${panel('状態変化',`${rows.length>8?filterBox({target:'history-events',label:'履歴を絞り込み',placeholder:'途切れ・プロセス・版'}):''}${table({caption:`途切れと状態の変化（${rows.length}件${h.truncated?'・古い記録は省略':''}）`,id:'history-events',sortable:true,columns:[{label:'時刻'},{label:'種別'},{label:'内容'},{label:'長さ'}],rows,empty:'この期間の途切れ・状態変化はありません。'})}`,{id:'events',icon:'clock'})}`;
}
// 端末を横長tableではなく応答gridのcardで出し、commit等の値も全文表示する
// (横スクロールと中途切れをなくす)。登録状態がactiveならpillは通信・processのみ。
const deviceItems=(rows,now,prefix)=>rows.map(row=>{const v=deviceView(row,now);return {
  href:`${prefix}/devices/${v.device_id}`,alias:v.alias,vitals:vitalsOf(v),
  pills:[...(v.registration==='active'?[]:[[STATUS_TONES.registration[v.registration]??'neutral',label(v.registration)]]),
    [STATUS_TONES.communication[v.communication]??'neutral',label(v.communication)],[STATUS_TONES.process[v.process]??'neutral',label(v.process)]],
  facts:[['最終接続',when(v.last_contact_at,now)],['モード',label(v.runtime_mode)],
    ['配備版',{html:`<code>${escapeHTML(v.installed_commit)}</code>`}],['実行版',{html:`<code>${escapeHTML(v.loaded_commit)}</code>`}],['Python',v.python_version],['macOS',v.macos_version],['Connector',v.connector_version]],
};});
// 支援操作の状態分類(self概要と顧客dashboardで共有): 未解決は結果不明・失敗のみ。
const OP_GROUPS=[['進行中','warning',['proposed','approved','queued','locally_admitted','grant_consumed','running','applying','applied','verified','restore_pending','held']],['結果不明・失敗','critical',['failed','unknown','restore_conflict','restore_unknown']],['完了','good',['succeeded','restored']],['取消・期限切れ・拒否','neutral',['canceled','expired','denied']]];
const sumStates=(c,states)=>states.reduce((n,k)=>n+(c[k]??0),0);
// 直近7日(JST暦日)×24時間の監査件数。where は呼び出し側の閲覧条件(顧客scopeは監査一覧と同じguard)で、alias a の audit_events に対する条件を渡す。
const JST_OFFSET=32400000,DAY=86400000;
async function auditHeatmapRows(repo,tenant,now,where={sql:'1=1',args:[]}) {
  const today=Math.floor((now+JST_OFFSET)/DAY),since=(today-6)*DAY-JST_OFFSET;
  const rows=await repo.rows(tenant,`SELECT CAST((a.created_at+${JST_OFFSET})/${DAY} AS INTEGER) AS d,CAST(((a.created_at+${JST_OFFSET})%${DAY})/3600000 AS INTEGER) AS h,count(*) AS n FROM audit_events a WHERE a.tenant_id=? AND a.created_at>=? AND ${where.sql} GROUP BY d,h`,[since,...where.args]);
  return Array.from({length:7},(_,k)=>{const d=today-6+k;return {label:new Date(d*DAY).toISOString().slice(5,10),cells:Array.from({length:24},(_,h)=>rows.find(r=>Number(r.d)===d&&Number(r.h)===h)?.n??0)};});
}
// 全領域の操作を1本の時間軸へ: 直近7日をJSTの4時間枠に分け、actionの接頭辞で領域laneへ振り分ける。件数だけを符号化し、resultからの成否推定はしない。
// where は呼び出し側の閲覧条件(顧客scopeは監査一覧と同じguard)。alias a の audit_events に対する条件を渡す。
const RIVER_LANES=[['端末・登録',/^(DEVICE|ENROLLMENT)_/],['配布・更新',/^(PROVISION|RELEASE|ROLLOUT|MCS)_/],['支援・診断',/^(SUPPORT|DIAGNOSTIC)_/],['閲覧・出力',/(_VIEWED|_READ|_EXPORTED)$/],['その他',/^/]];
const riverLane=action=>{const view=RIVER_LANES[3][1].test(action)?3:-1;return view>=0?view:RIVER_LANES.findIndex(([,re])=>re.test(action));};
async function auditRiver(repo,tenant,now,where={sql:'1=1',args:[]}) {
  const SLOT=14400000,last=Math.floor((now+JST_OFFSET)/SLOT),first=last-41;
  const rows=await repo.rows(tenant,`SELECT CAST((a.created_at+${JST_OFFSET})/${SLOT} AS INTEGER) AS slot,a.action AS action,count(*) AS n FROM audit_events a WHERE a.tenant_id=? AND a.created_at>=? AND (${where.sql}) GROUP BY slot,a.action ORDER BY n DESC LIMIT 2000`,[first*SLOT-JST_OFFSET,...where.args]);
  const bins=Array.from({length:42},(_,k)=>{const t=new Date((first+k)*SLOT),h=t.getUTCHours();return {label:`${t.toISOString().slice(5,10)} ${String(h).padStart(2,'0')}〜${String(h+4).padStart(2,'0')}時`,dayStart:h===0?t.toISOString().slice(5,10):''};});
  const lanes=RIVER_LANES.map(([label])=>({label,cells:bins.map(()=>({count:0,actions:[]}))}));
  for(const r of rows){const k=Number(r.slot)-first;if(k<0||k>41)continue;const cell=lanes[riverLane(String(r.action))].cells[k];cell.count+=r.n;cell.actions.push(`${r.action} ${r.n}`);}
  for(const l of lanes)for(const c of l.cells)c.detail=c.actions.slice(0,4).join(' · ')+(c.actions.length>4?` ほか${c.actions.length-4}種`:'');
  return {bins,lanes:lanes.filter((l,i)=>i<4||l.cells.some(c=>c.count))};
}
const riverPanel=river=>panel('イベントの流れ',eventRiver({key:'river',title:'全領域の操作（直近7日・4時間枠・JST）',...river}),{id:'river',icon:'pulse'});
// 端末の独立した4つの証拠(通信・プロセス・時計・観測)を、色を混ぜずにそのまま輪の4区画へ出す。
const observationTone=v=>['normal','online'].includes(v)?'good':v==='unknown'?'neutral':'warning';
const vitalsOf=v=>[['通信',STATUS_TONES.communication[v.communication]??'neutral',LABELS[v.communication]??v.communication],['プロセス',STATUS_TONES.process[v.process]??'neutral',LABELS[v.process]??v.process],
  ['時計',STATUS_TONES.clock_status[v.clock_status]??'neutral',LABELS[v.clock_status]??v.clock_status],['観測',observationTone(v.observation),LABELS[v.observation]??v.observation]];
const vitalItems=(views,prefix,now)=>views.filter(v=>v.registration==='active').map(v=>({href:`${prefix}/devices/${v.device_id}`,alias:v.alias,vitals:vitalsOf(v),note:ago(v.last_contact_at,now)}));
// 端末に属する画面(詳細・構成・telemetry・診断)の共通ヘッダー。どの画面でも同じ場所に端末の識別と状態、隣の画面へのtabを出す。
const deviceHub=(env,prefix,device,active,view=null)=>`${view?entityHeader({title:view.alias,glyph:vitalGlyph(vitalsOf(view),view.alias),
  pills:['registration','communication','process'].map(k=>[STATUS_TONES[k][view[k]]??'neutral',label(view[k])]),meta:{html:`端末ID <code>${escapeHTML(view.device_id)}</code>`}}):''}${tabs([['','詳細','detail'],['/history','履歴','history'],['/inventory','構成と脆弱性','inventory'],
  ...(telemetryEnabled(env)?[['/telemetry','テレメトリ','telemetry']]:[]),...(env.DIAGNOSTICS_ENABLED==='true'?[['/diagnostics','固定診断イベント','diagnostics']]:[])].map(([path,text,key])=>({href:`${prefix}/devices/${escapeHTML(device)}${path}`,label:text,current:key===active})),'端末の画面')}`;
const FIELD_TITLES=Object.fromEntries(DEVICE_FIELDS);
const statusPill=(k,v)=>({html:pill(STATUS_TONES[k]?.[v]??'neutral',label(v))});
const codeCell=v=>({html:`<code>${escapeHTML(v)}</code>`});
// 19項目の一列dlを、証拠の種類ごとの3群へ分ける。commit/IDは短縮せず全文。
const deviceFactGroups=(v,now)=>{const T=FIELD_TITLES,time=k=>[T[k],when(v[k],now)];return factGroups([
  ['接続と観測',[[T.communication,statusPill('communication',v.communication)],time('last_contact_at'),[T.observation,label(v.observation)],time('last_observed_at'),time('last_reported_at'),[T.clock_status,statusPill('clock_status',v.clock_status)]],'connection'],
  ['プロセスと版',[[T.process,statusPill('process',v.process)],[T.runtime_mode,label(v.runtime_mode)],[T.installed_commit,codeCell(v.installed_commit)],[T.loaded_commit,codeCell(v.loaded_commit)],[T.python_version,v.python_version],[T.macos_version,v.macos_version],[T.connector_version,v.connector_version]],'runtime'],
  ['登録と記録',[[T.alias,v.alias],[T.registration,statusPill('registration',v.registration)],time('created_at'),[T.sequence,v.sequence],[T.dropped_events,v.dropped_events],[T.device_id,codeCell(v.device_id)]],'record']]);};
const fmtBytes=n=>{if(!Number.isFinite(n))return n;const units=['bytes','KiB','MiB','GiB','TiB'];let v=n,i=0;while(v>=1024&&i<units.length-1){v/=1024;i++;}return i?`${v.toFixed(1)} ${units[i]}`:`${n} bytes`;};
const fmtSeconds=n=>{if(!Number.isFinite(n))return n;const d=Math.floor(n/86400),h=Math.floor(n%86400/3600),m=Math.floor(n%3600/60);return d?`${d}日 ${h}時間`:h?`${h}時間 ${m}分`:m?`${m}分 ${Math.floor(n%60)}秒`:`${n}秒`;};
// 概要の先頭に置く短い数値。数値は画面内の同じ集計から作り、推定や評価語を足さない。
const briefingStats=({active,online,points,limits,usedToday})=>[{icon:'signal',label:'接続中',value:`${online} / ${active} 台`},
  ...(points?[{icon:'audit',label:'監査（最新日）',value:`${points.at(-1).count} 件`}]:[]),
  ...(limits===undefined?[]:[{icon:'inbox',label:'本日の受付',value:limits?`${usedToday} / ${limits.fleet_day} 件`:'停止中'}])];
const quotaTone=(limits,usedToday)=>!limits?'critical':limits.fleet_day>0&&usedToday/limits.fleet_day>=.9?'critical':limits.fleet_day>0&&usedToday/limits.fleet_day>=.7?'warning':'good';
const auditTrendKpi=(points,href)=>({label:'監査イベント（14日）',value:points.reduce((n,p)=>n+p.count,0),unit:'件',hint:`最新日 ${points.at(-1)?.count??0} 件（UTC日）`,tone:'info',icon:'audit',href,trend:{values:points.map(p=>p.count),label:'監査イベント数の推移（14日）'}});
const heatmapPanel=rows=>panel('監査の時間帯',heatmap({key:'audit-hours',title:'監査イベント数（直近7日・時間帯別）',rows}),{id:'audit-hours',icon:'clock',description:'日本時間（JST）の暦日と時間帯で集計します。'});
const auditTable=(rows,caption)=>`${filterBox({target:'audit-table',label:'監査を絞り込み',placeholder:'操作・対象・結果'})}${table({caption,id:'audit-table',sortable:true,columns:[{label:'時刻'},{label:'操作'},{label:'対象'},{label:'結果'}],rows:rows.map(r=>[{text:jst(r.created_at),sort:r.created_at},r.action,r.resource_id,r.result]),empty:'監査の記録はありません。'})}`;
function inventoryExport(value) {
  const pick=(object,keys)=>Object.fromEntries(keys.filter(key=>Object.hasOwn(object??{},key)).map(key=>[key,object[key]]));
  const snapshot=value.snapshot?pick(value.snapshot,['snapshot_id','hash','health','complete','coverage','fetched_at','source_revision','collection_failed','lock_complete']):null;
  if(snapshot) {
    snapshot.runtime=pick(value.snapshot.runtime,['mode','python_version']);
    snapshot.excluded_counts=pick(value.snapshot.excluded_counts,['not_public','direct_source','invalid_metadata','metadata_error','conflicting_distribution']);
    snapshot.packages=value.snapshot.packages.map(p=>pick(p,['ecosystem','name','version','public']));
    snapshot.lock_discrepancies=value.snapshot.lock_discrepancies.map(p=>pick(p,['ecosystem','name','installed_version','locked_version','kind']));
  }
  const fields=['source','source_id','source_revision','source_hash','aliases','withdrawn','version','commit','version_match','exposure','intel_health','kev_health','known_exploited','resolution','kind','installed_version','locked_version','applies_to_current_inventory'];
  return {snapshot,sources:value.sources.map(source=>pick(source,['source','fetched_at','health','hash','source_revision','inventory_hash'])),
    findings:value.findings.map(f=>({...pick(f,fields),package:f.package?pick(f.package,['ecosystem','name']):null})),findings_truncated:value.findings.length===1000};
}

// 構成と脆弱性の表(自社・顧客scope共通)。検出結果は並べ替えと絞り込みができ、空のときも「安全」とは書かない。
const packageTable=packages=>`${packages.length>8?filterBox({target:'packages',label:'packageを絞り込み',placeholder:'名前・版'}):''}${table({caption:`導入package（${packages.length}件）`,id:'packages',sortable:true,columns:[{label:'package'},{label:'導入版'}],rows:packages.map(p=>[p.name,p.version]),empty:'報告されたpackageはありません。'})}`;
const sourceTable=sources=>table({caption:'情報源',columns:[{label:'情報源'},{label:'状態'},{label:'取得時刻'},{label:'版'}],rows:sources.map(r=>[r.source,r.health,{text:jst(r.fetched_at),sort:r.fetched_at},r.source_revision]),empty:'未照合です。'});
const findingTable=rows=>`${rows.length>5?filterBox({target:'findings',label:'検出結果を絞り込み',placeholder:'CVE・対象・状態'}):''}${table({caption:`検出結果（${rows.length}件）`,id:'findings',sortable:true,columns:[{label:'出典ID'},{label:'CVE'},{label:'対象'},{label:'照合した版'},{label:'構成'},{label:'版の一致'},{label:'到達性'},{label:'情報の状態'},{label:'実悪用情報'},{label:'解決状態'}],rows,empty:'検出結果はありません。'})}`;
// 全顧客の閲覧権限（/access）: 自分の fleet.health.read の状態、発行・失効、履歴。
function healthGrantContent(v,now) {
  const STATE={active:['good','有効'],scheduled:['info','開始前'],expired:['neutral','期限切れ'],revoked:['neutral','失効'],stale:['warning','無効（epoch変更）']};
  const c=v.current,missing=v.ready.contract?[]:['自社契約の行なし'];
  const issue=form('/admin/v1/access/health-grants',`<label>期間 <select name="duration">${Object.entries(HEALTH_GRANT_DURATIONS).map(([key,[text]])=>`<option value="${key}">${text}</option>`).join('')}</select></label>`,c?'発行し直す':'発行する');
  return `${entityHeader({title:'全顧客の稼働',pills:[c?['good','有効']:['neutral','権限なし'],...(c?[[c.expires_at-now<86400000?'warning':'info',remaining(c.expires_at,now)]]:[]),...missing.map(m=>['critical',m])],
    meta:c?{html:`<a href="/tenants">接続先一覧 ${icon('arrow')}</a> · 期限 ${escapeHTML(jst(c.expires_at))}`}:''})}
${panel('操作',missing.length&&!c?'<p class="empty">この状態では発行できません。</p>':`<p class="meta">契約が有効な全顧客の稼働を読めます。閲覧は各顧客の監査に残ります。</p>${actions([...(missing.length?[]:[issue]),...(c?[form('/admin/v1/access/health-grants/revoke',hidden('grant_id',c.grant_id),'失効する',true)]:[])])}`,{id:'actions',icon:'shield'})}
${panel('履歴',table({caption:`自分のgrant（${v.history.length}件）`,columns:[{label:'開始'},{label:'期限'},{label:'状態'}],rows:v.history.map(g=>[whenCell(g.not_before,now),{text:jst(g.expires_at),sort:g.expires_at},{html:pill(...STATE[g.state])}]),empty:'発行した記録はありません。'}),{id:'history',icon:'clock'})}`;
}
// 接続先一覧には2つの読み方がある。どちらも同じ要約（installationSummary）と同じ画面（portfolioPage）を使う。
// ・既定: このidentityが現在 fleet.read を持つ接続先だけを、接続先ごとに既存のguardと閲覧監査を通して読む。
//   D1呼び出しは1接続先あたり読取1回+閲覧監査commit1回のため、1画面の件数を PORTFOLIO_PAGE で固定する。
// ・全顧客の稼働（ADR-0017）: fleet.health.read を持つ自社operator_ownerは、稼働の判定に使う列だけを1回のSQLで読む。
const PORTFOLIO_PAGE=48,FLEET_PAGE=500,FLEET_ROWS=5000;
const FRESHNESS=[['online','オンライン（15分以内）','good'],['stale','遅延（15分〜24時間）','warning'],['offline','オフライン（24時間超）','critical'],['never_seen','未接続','neutral']];
const TONE_ORDER={critical:3,warning:2,neutral:1,good:0};
const worstFirst=(a,b)=>TONE_ORDER[b.tone]-TONE_ORDER[a.tone]||b.attention-a.attention||a.name.localeCompare(b.name);
// このidentityが現在 fleet.read を持つ顧客の接続先。候補の列挙と移動先の有無にだけ使い、表示可否は接続先ごとのguardが決める。
const READABLE=`FROM admin_scope_grants g
    JOIN admin_memberships m ON m.tenant_id=g.tenant_id AND m.issuer=g.issuer AND m.subject=g.subject AND m.active=1 AND m.role IN ('tenant_admin','support_operator','auditor')
    JOIN tenant_contracts c ON c.tenant_id=g.tenant_id AND c.state='active' AND c.consented_at<=? AND c.consent_expires_at>? AND c.policy_epoch=g.policy_epoch
    WHERE g.issuer=? AND g.subject=? AND g.environment=? AND g.permission='fleet.read' AND g.tenant_id!='self' AND g.realm_epoch=?
    AND g.revoked_at IS NULL AND g.not_before<=? AND g.expires_at>?`;
const readableArgs=(env,identity,now)=>[now,now,identity.issuer,identity.subject,env.ENVIRONMENT,env.REALM_EPOCH??null,now,now];
function installationSummary(tenant,installation,views,{expires=null,truncated=false,linked=true,gaps=0}={}) {
  const active=views.filter(v=>v.registration==='active'),attention=views.filter(needsAttention);
  const down=attention.filter(v=>v.communication==='offline'||v.process==='stopped').length,pending=views.filter(v=>v.registration==='pending').length;
  return {name:`${tenant} / ${installation}`,href:linked?`/tenants/${tenant}/${installation}/`:'',active:active.length,attention:attention.length,pending,truncated,expires,gaps,
    versions:[...new Set(active.map(v=>short(v.installed_commit)??'未取得'))],drift:active.some(v=>v.installed_commit&&v.loaded_commit&&v.installed_commit!==v.loaded_commit),
    ...Object.fromEntries(FRESHNESS.map(([k])=>[k,active.filter(v=>v.communication===k).length])),last:views.reduce((m,v)=>Math.max(m,v.last_contact_at??0),0)||null,
    tone:down?'critical':attention.length||pending?'warning':active.length?'good':'neutral',
    detail:down?`要対応 ${down}台`:attention.length?`要確認 ${attention.length}台`:pending?`承認待ち ${pending}台`:active.length?`正常 ${active.length}台`:'有効な端末なし'};
}
/**
 * 全顧客の稼働（ADR-0017）。fleet.health.read を現在持たなければ null を返し、呼び出し側は既定の読み方へ進む。
 * 読むのは稼働の判定に使う列だけで、端末ID・別名・構成・監査は読まない。guardは読取りSQLと閲覧監査のcommitの両方に入れる。
 * 閲覧は自社の監査へ毎回、各顧客の監査へは読んだ接続先ごとに、同じ担当者につき1時間に1行残す。顧客側の行は読取りの結果から
 * 作るので、上限で読まなかった接続先には残らず、読取りの後に契約が切れた顧客にも残る。
 */
async function fleetHealth(env,identity,clock,now) {
  try {
    const guard=fleetHealthGuard(env,identity);
    const grant=await env.FLEET_DB.prepare(`SELECT MAX(h.expires_at) AS expires FROM admin_scope_grants h WHERE h.tenant_id='self' AND h.issuer=? AND h.subject=? AND h.environment=?
      AND h.permission='fleet.health.read' AND h.realm_epoch=? AND h.policy_epoch=(SELECT policy_epoch FROM tenant_contracts WHERE tenant_id='self')
      AND h.revoked_at IS NULL AND h.not_before<=? AND h.expires_at>? AND (${guard.sql})`).bind(identity.issuer,identity.subject,env.ENVIRONMENT,env.REALM_EPOCH,now,now,...guard.args).first();
    if(!grant?.expires)return null;
    const contract="c.state='active' AND c.consented_at<=(unixepoch()*1000) AND c.consent_expires_at>(unixepoch()*1000)";
    const reported=path=>`CASE WHEN json_valid(d.snapshot) THEN json_extract(d.snapshot,'${path}') END`;
    const found=(await env.FLEET_DB.prepare(`SELECT i.tenant_id,i.installation_id,d.state,d.last_contact_at,d.last_observed_at,d.last_clock_status,d.observation_status,
        ${reported('$.runtime.mcs_process')} AS process,${reported('$.installed.mcs_commit')} AS installed_commit,${reported('$.runtime.loaded_commit')} AS loaded_commit,
        (SELECT COUNT(*) FROM contact_gaps x JOIN devices dx ON dx.tenant_id=x.tenant_id AND dx.device_id=x.device_id
          WHERE x.tenant_id=i.tenant_id AND dx.installation_id=i.installation_id AND dx.environment=i.environment AND x.ended_at>?) AS gaps
      FROM installations i JOIN tenant_contracts c ON c.tenant_id=i.tenant_id AND ${contract}
      LEFT JOIN devices d ON d.tenant_id=i.tenant_id AND d.installation_id=i.installation_id AND d.environment=i.environment AND d.state IN ('active','pending')
      WHERE i.tenant_id!='self' AND i.environment=? AND (${guard.sql}) ORDER BY i.tenant_id,i.installation_id LIMIT ?`).bind(now-86400000,env.ENVIRONMENT,...guard.args,FLEET_ROWS+1).all()).results;
    // 自分のgrantがある接続先だけ、詳細への移動先を付ける（移動先でも接続先ごとのguardを通る）。
    const own=new Set((await env.FLEET_DB.prepare(`SELECT DISTINCT g.tenant_id,g.installation_id ${READABLE}`).bind(...readableArgs(env,identity,now)).all()).results.map(g=>`${g.tenant_id}/${g.installation_id}`));
    const groups=new Map(),keyOf=r=>`${r.tenant_id}/${r.installation_id}`,read=found.slice(0,FLEET_ROWS),truncated=found.length>FLEET_ROWS;
    for(const r of read) {
      // 途切れの回数は履歴の画面と同じ数え方: 直近24時間に終わった途切れ（端末の今の状態によらない）と、進行中の途切れ。
      const key=keyOf(r),group=groups.get(key)??{tenant:r.tenant_id,installation:r.installation_id,views:[],gaps:r.gaps};groups.set(key,group);
      if(r.state===null)continue;
      group.gaps+=ongoingGap(r,now)?1:0;
      group.views.push(deviceView({...r,snapshot:JSON.stringify({installed:{mcs_commit:r.installed_commit},runtime:{mcs_process:r.process??'unknown',loaded_commit:r.loaded_commit}})},now));
    }
    // 顧客側の記録は接続先ごと。resourceを接続先のpathにして、顧客の監査画面（接続先scope）に出るようにする。
    const viewed=JSON.stringify([...groups.values()].map(g=>[g.tenant,`/tenants/${g.tenant}/${g.installation}/health`]));
    await new FleetRepository(env.FLEET_DB,clock,{tenant:'self',globalLimits:true}).commit('self',crypto.randomUUID(),now,'read','1=1',[],[
      [`INSERT INTO audit_events(tenant_id,audit_id,actor_kind,actor_id,action,resource_id,epoch,result,created_at)
        SELECT json_extract(j.value,'$[0]'),lower(hex(randomblob(16))),'admin',?,'FLEET_HEALTH_VIEWED',json_extract(j.value,'$[1]'),NULL,'read',$TIME FROM json_each(?) j
        WHERE NOT EXISTS(SELECT 1 FROM audit_events a WHERE a.tenant_id=json_extract(j.value,'$[0]') AND a.created_at>$TIME-3600000 AND a.action='FLEET_HEALTH_VIEWED' AND a.actor_id=?
          AND a.resource_id=json_extract(j.value,'$[1]')) AND $COMMIT`,[identity.subject,viewed,identity.subject]],
    ],{admin:{...identity,guard},audit:{action:'FLEET_HEALTH_VIEWED',resource:'/tenants'}});
    // 上限が接続先の途中に掛かったとき、その接続先は端末の一部しか読んでいない。
    const partial=truncated&&keyOf(found[FLEET_ROWS])===keyOf(read.at(-1))?keyOf(found[FLEET_ROWS]):null;
    return {expires:grant.expires,truncated,rows:[...groups].map(([key,g])=>installationSummary(g.tenant,g.installation,g.views,{linked:own.has(key),gaps:g.gaps,truncated:key===partial}))};
  } catch(error){if(error instanceof HttpError&&error.status===403)return null;throw error;}
}
// all: 集計に使う接続先、rows: この画面のマップと表に出す接続先。fleet は全顧客の稼働のときだけ渡す。
function portfolioPage(env,all,rows,{now,pageNo,size,more,self,fleet=null}) {
  const sum=k=>all.reduce((n,r)=>n+r[k],0),tones=t=>all.filter(r=>r.tone===t).length;
  const pager=pageNo>1||more?`<nav class="pager" aria-label="ページ">${pageNo>1?`<a href="${pageNo===2?'/tenants':`/tenants/-/${pageNo-1}`}">前の${size}件</a>`:''}<span class="meta">${pageNo}ページ目</span>${more?`<a href="/tenants/-/${pageNo+1}">次の${size}件 ${icon('arrow')}</a>`:''}</nav>`:'';
  // 版の分布は、既に読んだ端末の報告だけから数える。上位6版とそれ以外に分ける。
  const versionCount=new Map();for(const r of all)for(const v of r.versions)versionCount.set(v,(versionCount.get(v)??0)+1);
  const ranked=[...versionCount].sort((x,y)=>y[1]-x[1]||String(x[0]).localeCompare(String(y[0]))),rest=ranked.slice(6).reduce((n,[,c])=>n+c,0);
  const versionItems=[...ranked.slice(0,6).map(([v,c])=>({label:v,value:c,tone:v==='未取得'?'neutral':''})),...(rest?[{label:'その他',value:rest,tone:'neutral'}]:[])];
  const soon=at=>at-now<86400000,expiring=fleet?0:all.filter(r=>soon(r.expires)).length,drift=all.filter(r=>r.drift).length;
  const nameCell=r=>({html:r.href?`<a href="${r.href}">${escapeHTML(r.name)}</a>`:escapeHTML(r.name),sort:r.name});
  // 最後の列: 自分のgrantで読む一覧は閲覧期限、全顧客の稼働は直近24時間の途切れ回数。
  const lastColumn=fleet?{label:'途切れ（24時間）',num:true}:{label:'閲覧期限'};
  const lastCell=r=>fleet?r.gaps:{html:soon(r.expires)?pill('warning',remaining(r.expires,now),jst(r.expires)):`<span title="${escapeHTML(jst(r.expires))}">${escapeHTML(remaining(r.expires,now))}</span>`,sort:r.expires};
  const versionCell=r=>r.versions.length?{html:`<code>${escapeHTML(r.versions[0])}</code>${r.versions.length>1?` 他${r.versions.length-1}`:''}${r.drift?` ${pill('warning','未反映','実行中の版が配備版と異なります')}`:''}`,sort:r.versions[0]}:{html:'<span class="meta">—</span>',sort:''};
  // 状態マップは、1画面の接続先が多いときだけ全幅に置く。
  const map=panel('状態マップ',tileGrid(rows.map(r=>({href:r.href,label:r.name,tone:r.tone,detail:r.detail})),{label:'接続先の状態'}),{id:'map',icon:'tenants'}),wideMap=rows.length>PORTFOLIO_PAGE;
  const chips=[['critical','要対応'],['warning','要確認'],['good','正常'],['neutral','端末なし']].map(([key,label])=>({key,label,tone:key,count:rows.filter(r=>r.tone===key).length})).filter(c=>c.count);
  const content=all.length?`${statusBanner(all.filter(r=>r.tone!=='good').map(r=>({tone:r.tone})),{anchor:'tenant-list',stats:[{icon:'tenants',label:fleet?'全顧客の接続先':'接続先',value:`${all.length} 件`},{icon:'signal',label:'接続中',value:`${sum('online')} / ${sum('active')} 台`},{icon:'tag',label:'配備版',value:`${versionCount.size} 種`},...(expiring?[{icon:'clock',label:'閲覧期限24時間以内',value:`${expiring} 件`}]:[]),...(fleet&&soon(fleet.expires)?[{icon:'clock',label:'閲覧期限',value:remaining(fleet.expires,now)}]:[])]})}
${kpiRow([{label:'要対応の接続先',value:tones('critical'),unit:'件',tone:tones('critical')?'critical':'good',icon:'alert'},{label:'要確認の接続先',value:tones('warning'),unit:'件',tone:tones('warning')?'warning':'good',icon:'alert'},{label:'正常な接続先',value:tones('good'),unit:'件',tone:'good',icon:'check'},
  {label:'有効な端末',value:sum('active'),unit:'台',tone:'info',icon:'devices'},{label:'承認待ちの端末',value:sum('pending'),unit:'台',tone:sum('pending')?'warning':'good',icon:'enroll'},{label:'版が未反映',value:drift,unit:'件',tone:drift?'warning':'good',icon:'tag'}])}
${wideMap?map:''}<div class="grid-2">${wideMap?'':map}${panel('端末の通信',statusBar({key:'fleet',title:'有効な端末の通信状態',segments:FRESHNESS.map(([k,l,t])=>({label:l,tone:t,value:sum(k)})),empty:'有効な端末はありません。'}),{id:'freshness',icon:'signal'})}${panel('配備版',stateBars({key:'versions',title:'配備版ごとの接続先数',items:versionItems,empty:'版の報告はありません。'}),{id:'versions',icon:'tag'})}</div>
${panel('接続先',`${filterBox({target:'tenant-list',label:'接続先を絞り込み',placeholder:'接続先・状態・版',chips})}${table({caption:`接続先（${all.length}件${all.length>rows.length?`中 ${rows.length}件`:''}${fleet?.truncated?'・上限まで表示':''}）`,id:'tenant-list',sortable:true,keys:rows.map(r=>r.tone),columns:[{label:'接続先'},{label:'状態'},{label:'端末',num:true},{label:'通信'},{label:'配備版'},{label:'最終接続'},lastColumn],
  rows:rows.map(r=>[nameCell(r),{html:pill(r.tone,r.detail),sort:3-TONE_ORDER[r.tone]},r.truncated?`${r.active}+`:r.active,{html:miniBar(FRESHNESS.map(([k,l,t])=>({label:l,tone:t,value:r[k]}))),sort:r.active?r.online/r.active:-1},versionCell(r),r.last?whenCell(r.last,now):'未接続',lastCell(r)]),empty:'閲覧できる接続先はありません。'})}`,{id:'tenants',icon:'tenants'})}${pager}`
    :`<p class="empty">閲覧できる接続先はありません。</p>${self&&env.CUSTOMER_ENABLED==='true'&&pageNo===1?`<p><a href="/access">全顧客の閲覧権限 ${icon('arrow')}</a></p>`:''}${pager}`;
  return page('接続先一覧',content,'',crypto.randomUUID(),'',{env,active:'tenants',updatedAt:jst(now),portfolio:true,self});
}
async function tenantPortfolio(request,env,clock,fetcher,pageNo) {
  if(request.method!=='GET'||request.headers.has('range'))throw new HttpError(400,'UNKNOWN_ROUTE');
  const now=clock(),identity=await verifiedAccessIdentity(request,env,now,fetcher);
  const fleet=await fleetHealth(env,identity,clock,now);
  if(fleet) {
    const all=fleet.rows.sort(worstFirst);
    return portfolioPage(env,all,all.slice((pageNo-1)*FLEET_PAGE,pageNo*FLEET_PAGE),{now,pageNo,size:FLEET_PAGE,more:all.length>pageNo*FLEET_PAGE,self:true,fleet});
  }
  // 候補の列挙。現在のmembership・契約・grantを同じSQLで確かめ、全ページを通して重い順に並べる。重さは表示の区分
  // （installationSummary の tone）と同じ判定で、端末の表示（deviceView・needsAttention）をSQLで写したもの。表示する状態は
  // 下で接続先ごとに読んだ端末から求める。device grantは、そのgrantが指す端末だけを重さに数える。
  // 閲覧期限は、grantの期限と契約の同意期限の早い方。
  const process="COALESCE(CASE WHEN json_valid(d.snapshot) THEN json_extract(d.snapshot,'$.runtime.mcs_process') END,'unknown')";
  const candidates=(await env.FLEET_DB.prepare(`SELECT tenant_id,installation_id,MAX(expires_at) AS expires_at,MAX(severity) AS severity FROM (
    SELECT g.tenant_id,g.installation_id,MIN(g.expires_at,c.consent_expires_at) AS expires_at,COALESCE((SELECT MAX(CASE
        WHEN d.state='pending' THEN 2
        WHEN d.last_contact_at<? OR ${process}='stopped' THEN 3
        WHEN d.last_contact_at IS NULL OR d.last_contact_at<? OR COALESCE(d.last_clock_status,'unknown')!='ok' OR ${process}!='running'
          OR CASE WHEN d.observation_status IS NOT NULL AND d.observation_status!='normal' THEN d.observation_status NOT IN ('online','unknown') ELSE d.last_observed_at<? END THEN 2
        ELSE 0 END)
      FROM devices d WHERE d.tenant_id=g.tenant_id AND d.installation_id=g.installation_id AND d.environment=g.environment AND d.state IN ('active','pending')
        AND (g.scope_kind='installation' OR d.device_id=g.device_id)),1) AS severity
    ${READABLE})
    GROUP BY tenant_id,installation_id ORDER BY severity DESC,tenant_id,installation_id LIMIT ? OFFSET ?`)
    .bind(now-86400000,now-ONLINE_MS,now-ONLINE_MS,...readableArgs(env,identity,now),PORTFOLIO_PAGE+1,(pageNo-1)*PORTFOLIO_PAGE).all()).results;
  const summarize=async({tenant_id:tenant,installation_id:installation,expires_at:expires})=>{
    const s={tenant,installation,environment:env.ENVIRONMENT},repo=new FleetRepository(env.FLEET_DB,clock,{tenant,globalLimits:true});
    try {
      const rowGuard=adminScopeGuard(env,s,identity,{permission:'fleet.read',resourceAlias:'d'});
      const devices=await repo.rows(tenant,`SELECT d.* FROM devices d WHERE d.tenant_id=? AND (${rowGuard.sql}) ORDER BY d.created_at DESC LIMIT 100`,rowGuard.args);
      // 接続先の概要と同じ閲覧監査。読んだ端末すべてをcommit時に再検査し、通らない接続先は一覧に出さない。
      const guard=adminReadGuard(env,s,identity,'fleet.read',devices.map(d=>d.device_id));
      await repo.commit(tenant,crypto.randomUUID(),now,'read','1=1',[],[],{admin:{...identity,guard},audit:{action:'CONSOLE_VIEWED',resource:`/tenants/${tenant}/${installation}/summary`}});
      return installationSummary(tenant,installation,devices.map(row=>deviceView(row,now)),{expires,truncated:devices.length===100});
    } catch(error){if(error instanceof HttpError&&error.status===403)return null;throw error;}
  };
  const rows=[];
  for(let i=0;i<Math.min(candidates.length,PORTFOLIO_PAGE);i+=8)rows.push(...(await Promise.all(candidates.slice(i,Math.min(i+8,PORTFOLIO_PAGE)).map(summarize))).filter(Boolean));
  rows.sort(worstFirst);
  const self=Boolean(await env.FLEET_DB.prepare("SELECT 1 AS present FROM admin_memberships WHERE tenant_id='self' AND issuer=? AND subject=? AND active=1 AND role='operator_owner'").bind(identity.issuer,identity.subject).first());
  return portfolioPage(env,rows,rows,{now,pageNo,size:PORTFOLIO_PAGE,more:candidates.length>PORTFOLIO_PAGE,self});
}
async function customerConsole(request,env,clock,fetcher,path,id) {
  if(env.CUSTOMER_ENABLED!=='true')throw new HttpError(403,'SCOPE_DENIED');
  const portfolio=/^\/tenants(?:\/-\/([1-9][0-9]{0,3}))?$/.exec(path);
  if(portfolio)return await tenantPortfolio(request,env,clock,fetcher,Number(portfolio[1]??1));
  const parsed=/^\/tenants\/([a-z0-9][a-z0-9_-]{0,63})\/([a-z0-9][a-z0-9_-]{0,63})(\/.*)?$/.exec(path);
  if(!parsed||parsed[1]==='self')throw new HttpError(403,'SCOPE_DENIED');
  if(!['GET','POST'].includes(request.method)||request.headers.has('range'))throw new HttpError(400,'UNKNOWN_ROUTE');
  const now=clock(),identity=await verifiedAccessIdentity(request,env,now,fetcher),prefix=`/tenants/${parsed[1]}/${parsed[2]}`,relative=parsed[3]??'/';
  const installation=await env.FLEET_DB.prepare('SELECT environment FROM installations WHERE tenant_id=? AND installation_id=? AND environment=?').bind(parsed[1],parsed[2],env.ENVIRONMENT).first();
  if(!installation)throw new HttpError(403,'SCOPE_DENIED');
  const s={tenant:parsed[1],installation:parsed[2],environment:installation.environment},repo=new FleetRepository(env.FLEET_DB,clock,{tenant:s.tenant,globalLimits:true});
  const diagnosticDevice=/^\/devices\/([0-9a-f-]{36})\/diagnostics$/.exec(relative)?.[1];
  if(diagnosticDevice){if(request.method!=='GET'||!uuid(diagnosticDevice))throw new HttpError(400,'UNKNOWN_ROUTE');return await diagnosticsPage(env,s,repo,identity,diagnosticDevice,now,prefix);}
  if(relative==='/provisioning') {
    if(request.method!=='GET')throw new HttpError(400,'UNKNOWN_ROUTE');
    return await provisioningPage(env,s,repo,identity,now,prefix);
  }
  if(relative==='/web/observations') {
    if(request.method!=='GET')throw new HttpError(400,'UNKNOWN_ROUTE');
    return await webObservationPage(env,s,identity,clock,prefix);
  }
  const guard=(permission,options={})=>adminScopeGuard(env,s,identity,{permission,...options});
  const role=async(permission,options={})=>{
    try{return await lookupMembership(env.FLEET_DB,s,identity,env,{permission,...options,...(!options.device?{resourceAlias:'d'}:{})});}
    catch(error){if(error?.status!==403||options.device)throw error;return lookupMembership(env.FLEET_DB,s,identity,env,{permission});}
  };
  const canManage=async(permission,device=null)=>{
    try{return await lookupMembership(env.FLEET_DB,s,identity,env,{permission,device})==='tenant_admin';}
    catch(error){if(error?.status===403)return false;throw error;}
  };
  // Mirrors the route's own role() check so a link is shown exactly when the target page would authorize the read.
  const canRead=async(permission,device=null)=>{
    try{await role(permission,device?{device}:{});return true;}
    catch(error){if(error?.status===403)return false;throw error;}
  };
  if(request.method==='POST') {
    const {body,raw}=await readJSON(request),csrf=body?.csrf;if(body&&typeof body==='object')delete body.csrf;
    await verifyCSRF(request,env,identity,csrf,now,s.tenant);
    if(relative.startsWith('/admin/v1/diagnostics/')) {
      if(raw[0]===239&&raw[1]===187&&raw[2]===191)throw new HttpError(400,'INVALID_JSON');
      return response(200,await diagnosticsAdminMutation(relative,body,env,s,repo,identity,id,now,{requestHash:await digest(raw)}),id);
    }
    if(relative.startsWith('/admin/v1/provisioning/')) {
      if(raw[0]===239&&raw[1]===187&&raw[2]===191)throw new HttpError(400,'INVALID_JSON');
      const result=await provisionAdminMutation(relative,body,env,s,repo,identity,id,now,{requestHash:await digest(raw)});
      return response(result.status,result.data,id);
    }
    if(relative.startsWith('/admin/v1/support/')) {
      if((relative.startsWith('/admin/v1/support/restarts/')||relative.startsWith('/admin/v1/support/configurations/')||relative.startsWith('/admin/v1/support/releases/'))&&raw[0]===239&&raw[1]===187&&raw[2]===191)throw new HttpError(400,'INVALID_JSON');
      const result=await supportAdminMutation(relative,body,env,s,repo,identity,id,now,{requestHash:await digest(raw),request});
      return result instanceof Response?result:response(result.status,result.data,id);
    }
    if(relative.startsWith('/admin/v3/mcs/')) {
      if(raw[0]===239&&raw[1]===187&&raw[2]===191)throw new HttpError(400,'INVALID_JSON');
      const membership=await role('fleet.manage').catch(error=>{if(error?.status===403)return null;throw error;});
      if(!['tenant_admin','operator_owner'].includes(membership))throw new HttpError(403,'SCOPE_DENIED');
      // global rollout policyはself operator_owner専用。grantの最終判定はcommit guardが担う。
      if(relative.startsWith('/admin/v3/mcs/policies/')&&(s.tenant!=='self'||membership!=='operator_owner'))throw new HttpError(403,'SCOPE_DENIED');
      const result=await autoAdminMutation(relative,body,env,s,repo,identity,id,now);
      return contractResponse(result.status,result.data);
    }
    if(relative==='/admin/v1/tenant/stop') {
      const result=await requestTenantStop(body,env,s,repo,identity,id,now);
      return response(result.status,result.data,id);
    }
    let permission='fleet.manage',device=null;
    if(relative==='/admin/v1/notifications/policy') {permission='notification.send';device=body.device_id;}
    else if(relative==='/admin/v1/inventory/policy') {permission='inventory.manage';device=body.device_id;}
    else if(['/admin/v1/devices/suspend','/admin/v1/devices/revoke'].includes(relative))device=body.device_id;
    else if(['/admin/v1/enrollments/approve','/admin/v1/enrollments/reject'].includes(relative)) {
      if(!uuid(body.enrollment_id))throw new HttpError(400,'INVALID_FIELDS');
      const permissionGuard=guard(permission,{resourceAlias:'d'});
      const row=await repo.one(s.tenant,`SELECT e.device_id FROM enrollments e JOIN devices d ON d.tenant_id=e.tenant_id AND d.device_id=e.device_id
        WHERE e.tenant_id=? AND e.enrollment_id=? AND e.installation_id=? AND e.environment=? AND (${permissionGuard.sql})`,[body.enrollment_id,s.installation,s.environment,...permissionGuard.args]);
      if(!row)throw new HttpError(403,'SCOPE_DENIED');device=row.device_id;
    } else if(relative!=='/admin/v1/enrollments')throw new HttpError(400,'UNKNOWN_ROUTE');
    if(device!==null&&!uuid(device))throw new HttpError(403,'SCOPE_DENIED');
    if(!await canManage(permission,device))throw new HttpError(403,'SCOPE_DENIED');
    identity.guard=guard(permission,{device});
    const result=await adminMutation(relative,body,env,s,guardedRepository(repo,identity.guard),identity,id,now);
    return response(result.status,result.data,id);
  }
  if(relative==='/support'||relative.startsWith('/support/'))return await supportPage(env,s,repo,identity,relative,now,prefix);
  const match=/^\/devices\/([0-9a-f-]{36})(?:\/(inventory|export|telemetry|history))?$/.exec(relative),device=match?.[1]??null;
  if(device&&!uuid(device))throw new HttpError(403,'SCOPE_DENIED');
  if(!['/','/devices','/audit','/enrollments','/export'].includes(relative)&&!match)throw new HttpError(400,'UNKNOWN_ROUTE');
  const permission=relative==='/audit'?'audit.read':relative==='/export'||match?.[2]==='export'?'export.read':match?.[2]==='inventory'?'inventory.read':'fleet.read';
  await role(permission,device?{device}:{});
  const readGuard=guard(permission,device?{device}:{}),readRepo=guardedRepository(repo,readGuard);
  const rowGuard=guard(permission,{resourceAlias:'d'});
  const devices=await repo.rows(s.tenant,`SELECT d.* FROM devices d WHERE d.tenant_id=? AND (${rowGuard.sql})${device?' AND d.device_id=?':''} ORDER BY d.created_at DESC LIMIT 100`,[...rowGuard.args,...(device?[device]:[])]);
  if(device&&!devices.length)throw new HttpError(403,'SCOPE_DENIED');
  // 閲覧監査のcommitで、読んだ端末すべてのgrantを再検査する。可視deviceが0台でもscope内のgrantの失効は403になる。
  identity.guard=device?readGuard:adminReadGuard(env,s,identity,permission,devices.map(d=>d.device_id));
  await repo.commit(s.tenant,id,now,'read','1=1',[],[],{admin:identity,audit:{action:'CONSOLE_VIEWED',resource:device??prefix+relative}});
  const csrf=await csrfToken(env,identity,now,s.tenant),nonce=crypto.randomUUID(),render=(title,content,active)=>page(title,content,csrf,nonce,prefix,{env,active,updatedAt:jst(now)});
  // tenant集計はinstallation scopeで読めるmemberだけへ。device-scopeのみのmemberは端末cardと要確認のみ。
  const installScope=async permission=>{try{await lookupMembership(env.FLEET_DB,s,identity,env,{permission});return true;}catch(error){if(error?.status===403)return false;throw error;}};
  if(relative==='/export'||match?.[2]==='export') {
    const data=[];
    for(const row of devices) {
      const deviceRepo=guardedRepository(repo,guard('export.read',{device:row.device_id}));
      data.push({device:deviceView(row,now),inventory:inventoryExport(await inventoryView(s,deviceRepo,row.device_id,now))});
    }
    return new Response(JSON.stringify({schema_version:'sdc.customer.export.v1',scope:s,devices:data,devices_truncated:devices.length===100}),{headers:{'content-type':'application/json;charset=utf-8','content-disposition':'attachment; filename="csdc-export.json"','cache-control':'no-store','x-content-type-options':'nosniff','content-security-policy':"default-src 'none'; frame-ancestors 'none'"}});
  }

  if(relative==='/devices') {
    const exportLink=await canRead('export.read')?`<p><a href="${prefix}/export">${icon('download')}構成・脆弱性データ（JSON）</a></p>`:'';
    return render('端末一覧',`${exportLink}${filterBox({target:'device-cards',label:'端末を絞り込み',placeholder:'別名・状態・版'})}${deviceCards(deviceItems(devices,now,prefix),{id:'device-cards'})}`,'devices');
  }
  if(relative==='/') {
    const views=devices.map(row=>deviceView(row,now));
    const active=views.filter(v=>v.registration==='active');
    const attention=views.filter(needsAttention);
    const fresh=k=>active.filter(v=>v.communication===k).length;
    const deviceRead=guard('fleet.read',{resourceAlias:'d'}),installRead=guard('fleet.read');
    const pending=await repo.rows(s.tenant,`SELECT e.alias,e.state,e.issued_at FROM enrollments e WHERE e.tenant_id=? AND e.installation_id=? AND e.environment=? AND e.state IN ('issued','claimed','admin_approved')
      AND ((e.device_id IS NULL AND (${installRead.sql})) OR EXISTS(SELECT 1 FROM devices d WHERE d.tenant_id=e.tenant_id AND d.device_id=e.device_id AND (${deviceRead.sql}))) ORDER BY e.issued_at DESC LIMIT 20`,[s.installation,s.environment,...installRead.args,...deviceRead.args]);

    const support=env.SUPPORT_ENABLED==='true'&&await installScope('support.read');
    const countStates=async tableName=>Object.fromEntries((await repo.rows(s.tenant,`SELECT state,count(*) AS n FROM ${tableName} WHERE tenant_id=? AND installation_id=? AND environment=? GROUP BY state`,[s.installation,s.environment])).map(r=>[r.state,r.n]));
    const [cases,ops]=support?await Promise.all([countStates('support_cases'),countStates('support_operations')]):[{},{}];
    const unresolvedOps=sumStates(ops,OP_GROUPS[1][2]),inflightOps=sumStates(ops,OP_GROUPS[0][2]);
    const inventoryScope=await installScope('inventory.read');
    const proposals=inventoryScope?await kevRemediationProposals(repo,s,{guard:guard('inventory.read',{resourceAlias:'d'})}):[];
    const notices=env.NOTIFICATIONS_ENABLED==='true'?await repo.rows(s.tenant,`SELECT n.state AS state,count(*) AS n FROM notification_outbox n JOIN devices d ON d.tenant_id=n.tenant_id AND d.device_id=n.device_id WHERE n.tenant_id=? AND (${deviceRead.sql}) GROUP BY n.state`,[...deviceRead.args]):[];
    const noticeCount=k=>notices.find(r=>r.state===k)?.n??0;
    const auditRead=await canRead('audit.read'),auditAgg=await installScope('audit.read');
    const auditDevice=guard('audit.read',{resourceAlias:'d'}),installationAudit=guard('audit.read');
    // 監査一覧と同じ閲覧条件。イベントの流れもこの条件だけで集計する。
    const auditWhere={sql:`(EXISTS(SELECT 1 FROM devices d WHERE d.tenant_id=a.tenant_id AND (d.device_id=a.resource_id OR EXISTS(SELECT 1 FROM enrollments e WHERE e.tenant_id=d.tenant_id AND e.device_id=d.device_id AND e.enrollment_id=a.resource_id)) AND (${auditDevice.sql}))
      OR (substr(a.resource_id,1,?)=? AND (${installationAudit.sql})))`,args:[...auditDevice.args,(prefix+'/').length,prefix+'/',...installationAudit.args]};
    const audits=auditRead?await repo.rows(s.tenant,`SELECT a.action,a.resource_id,a.result,a.created_at FROM audit_events a WHERE a.tenant_id=? AND ${auditWhere.sql} ORDER BY a.created_at DESC LIMIT 10`,auditWhere.args):[];
    const river=auditRead?await auditRiver(repo,s.tenant,now,auditWhere):null;
    const integrity=auditAgg?await auditIntegrityView(repo,s.tenant).catch(()=>null):null;
    const quota=await installScope('fleet.read');
    const day=new Date(now).toISOString().slice(0,10),month=day.slice(0,7);
    const limits=quota?await repo.one(s.tenant,'SELECT fleet_day,device_day,fleet_month FROM request_limits WHERE tenant_id=?'):null;
    const usage=quota?await repo.rows(s.tenant,'SELECT resource,bucket,count FROM admission_usage WHERE tenant_id=? AND bucket IN (?,?)',[day,month]):[];
    const used=(resource,bucket)=>usage.find(u=>u.resource===resource&&u.bucket===bucket)?.count??0;
    const since=Date.parse(day+'T00:00:00Z')-13*86400000;
    const activity=auditAgg?await repo.rows(s.tenant,`SELECT date(a.created_at/1000,'unixepoch') AS bucket,count(*) AS count FROM audit_events a WHERE a.tenant_id=? AND a.created_at>=? AND ${auditWhere.sql} GROUP BY bucket`,[since,...auditWhere.args]):[];
    const points=Array.from({length:14},(_,k)=>{const bucket=new Date(since+k*86400000).toISOString().slice(0,10);return {bucket:bucket.slice(5),count:activity.find(a=>a.bucket===bucket)?.count??0};});
    const todo=[...attention.map(v=>{const r=attentionReasons(v);return {tone:v.communication==='offline'||v.process==='stopped'?'critical':'warning',status:r[0],title:v.alias,detail:r.slice(1).join(' / '),href:`${prefix}/devices/${v.device_id}`,action:'詳細'};}),
      ...(pending.length?[{tone:'warning',status:'承認待ち',title:`端末登録 ${pending.length}件`,href:`${prefix}/enrollments`,action:'登録'}]:[]),
      ...(unresolvedOps?[{tone:'critical',status:'結果不明・失敗',title:`支援操作 ${unresolvedOps}件`,detail:'再実行せず履歴を照合',href:`${prefix}/support`,action:'案件'}]:[]),
      ...(proposals.length?[{tone:'critical',status:'実悪用情報',title:`KEV対象package ${proposals.length}件`,detail:'修復rolloutの候補',href:`${prefix}/devices`,action:'端末'}]:[]),
      ...(quota&&!limits?[{tone:'critical',status:'受付停止',title:'受付上限が未設定'}]:[])];
    const kpis=[{label:'有効な端末',value:active.length,unit:'台',tone:active.length?'good':'neutral',icon:'devices',href:`${prefix}/devices`},{label:'要確認の端末',value:attention.length,unit:'台',tone:attention.length?'warning':'good',icon:'alert',href:`${prefix}/devices`},{label:'登録待ち',value:pending.length,unit:'件',tone:pending.length?'warning':'good',icon:'enroll',href:`${prefix}/enrollments`}];
    if(support)kpis.push({label:'開いている案件',value:cases.open??0,unit:'件',tone:'info',icon:'file',href:`${prefix}/support`},{label:'支援操作（進行中）',value:inflightOps,unit:'件',tone:inflightOps?'warning':'good',icon:'support',href:`${prefix}/support`},{label:'支援操作（未解決）',value:unresolvedOps,unit:'件',tone:unresolvedOps?'critical':'good',icon:'support',href:`${prefix}/support`});
    if(env.NOTIFICATIONS_ENABLED==='true')kpis.push({label:'未達の通知',value:noticeCount('pending')+noticeCount('failed'),unit:'件',tone:noticeCount('pending')+noticeCount('failed')?'warning':'good',icon:'bell',href:`${prefix}/devices`});
    if(inventoryScope)kpis.push({label:'KEV対象package',value:proposals.length,unit:'件',tone:proposals.length?'critical':'good',icon:'shield'});
    if(quota)kpis.push({label:'本日の受付',value:limits?used('fleet',day):'—',unit:limits?`/ ${limits.fleet_day} 件`:'',hint:`UTC ${day}`,tone:limits?'info':'critical',icon:'inbox'});
    if(auditAgg)kpis.push(auditTrendKpi(points,`${prefix}/audit`));
    const exportLink=await canRead('export.read')?`<p><a href="${prefix}/export">${icon('download')}構成・脆弱性データ（JSON）</a></p>`:'';
    const kevPanel=inventoryScope?panel('修復rollout案（KEV）',proposals.length?`<ul class="attention">${proposals.map(p=>`<li><span>${pill('critical','KEV')} <strong>${escapeHTML(p.name)}</strong>${p.ecosystem?` <span class="meta">${escapeHTML(p.ecosystem)}</span>`:''} <span class="meta">影響端末 ${p.affected_count}台${p.devices_truncated?'（表示は一部）':''} / 固定版候補: ${escapeHTML(p.suggested_target??'未固定')}</span></span><a href="${prefix}/devices">端末</a></li>`).join('')}</ul>`:'<p class="empty">該当なし</p>',{id:'kev',icon:'shield',description:'実悪用情報のあるopen findingをpackage単位で束ねた候補です。'}):'';
    const noticePanel=env.NOTIFICATIONS_ENABLED==='true'?panel('通知の配信状況',statusBar({key:'notices',title:'通知の状態',unit:'件',segments:[['pending','送信待ち','warning'],['dispatching','結果確認中','warning'],['accepted','送信先受付','good'],['failed','未達','critical'],['unknown','結果不明','critical'],['canceled','取消済み','neutral']].map(([k,l,t])=>({label:l,tone:t,value:noticeCount(k)})),empty:'通知履歴はありません。'}),{id:'notices',icon:'bell'}):'';
    const supportPanels=support?`<div class="grid-2">${panel('支援案件',statusBar({key:'cases',title:'サポート案件',unit:'件',segments:[['open','開いている','info'],['closed','終了','good'],['expired','期限切れ','neutral'],['canceled','取消','neutral']].map(([k,l,t])=>({label:l,tone:t,value:cases[k]??0})),empty:'案件はありません。'})+`<p><a href="${prefix}/support">サポート案件 ${icon('arrow')}</a></p>`,{id:'cases',icon:'file'})}${panel('支援操作',statusBar({key:'ops',title:'支援操作（診断）',unit:'件',segments:OP_GROUPS.map(([g,t,states])=>({label:g,tone:t,value:sumStates(ops,states)})),empty:'操作はありません。'}),{id:'ops',icon:'support'})}</div>`:'';
    const auditPanels=auditAgg?`<div class="grid-2">${panel('監査の推移',activityChart({key:'audit',title:'監査イベント数（直近14日）',points}),{id:'activity',icon:'chart',description:'サーバー時刻のUTC日で集計します。'})}${integrity?panel('監査の整合',facts([['chain head（sha256）',{html:`<code>${escapeHTML(integrity.chain?.head_hash??'未連鎖')}</code>`}],['chain seq',integrity.chain?.seq??'—'],['未連鎖の行',integrity.pending_unlinked],['最新の署名digest',integrity.latest_digest?{html:`<code>${escapeHTML(integrity.latest_digest.head_hash)}</code>`}:'未発行'],['digest発行時刻',integrity.latest_digest?jst(integrity.latest_digest.created_at):'—']]),{id:'integrity',icon:'shield'}):''}</div>`:'';
    const telemetryPanel=await telemetryFleetPanel(env,s,repo,devices,now,prefix,deviceRead);
    let content=`${statusBanner(todo,{stats:briefingStats({active:active.length,online:fresh('online'),points:auditAgg?points:null,limits:quota?limits:undefined,usedToday:used('fleet',day)})})}
${vitalStrip(vitalItems(views,prefix,now))}
${kpiRow(kpis)}
<div class="grid-2">${panel('要確認',attentionList(todo),{id:'attention',icon:'alert'})}${panel('通信の鮮度',statusBar({key:'freshness',title:'有効な端末の通信状態',segments:FRESHNESS.map(([k,l,t])=>({label:l,tone:t,value:fresh(k)})),empty:'有効な端末はありません。'}),{id:'freshness',icon:'signal'})}</div>
${river?riverPanel(river):''}
${panel('端末',`${devices.length>3?filterBox({target:'device-cards',label:'端末を絞り込み',placeholder:'別名・状態・版'}):''}${deviceCards(deviceItems(devices,now,prefix),{id:'device-cards'})}`,{id:'devices',icon:'devices'})}
${arrange([[proposals.length?'critical':'good',kevPanel],[unresolvedOps?'critical':inflightOps?'warning':'good',supportPanels],[noticeCount('failed')+noticeCount('unknown')?'critical':noticeCount('pending')?'warning':'good',noticePanel],[quota?quotaTone(limits,used('fleet',day)):'good',quota?panel('受付量と上限',limits?`${meter({label:`本日（UTC ${day}）の受付`,used:used('fleet',day),limit:limits.fleet_day})}${meter({label:`今月（UTC ${month}）の受付`,used:used('fleet',month),limit:limits.fleet_month})}${facts([['端末ごとの1日上限',`${limits.device_day} 件`]])}`:'<p class="warning">上限が未設定のため、受付は停止しています。</p>',{id:'quota',icon:'inbox'}):''],['info',telemetryPanel],['info',auditPanels]])}
${auditRead?panel('最近の監査（10件）',`${table({caption:'最近の監査（10件）',columns:[{label:'時刻'},{label:'操作'},{label:'対象'},{label:'結果'}],rows:audits.map(r=>[jst(r.created_at),r.action,r.resource_id,r.result]),empty:'監査の記録はありません。'})}<p><a href="${prefix}/audit">すべて見る ${icon('arrow')}</a></p>`,{id:'audit',icon:'audit'}):''}
${exportLink}`;
    if(await canManage('lifecycle.manage'))content+=`<h2>接続契約の停止</h2><p class="meta">この顧客の新しい通信と操作を停止します。</p><form data-api="${prefix}/admin/v1/tenant/stop" data-stop="true">${hidden('stop_id',crypto.randomUUID())}<label>顧客IDを入力して確認 <input name="confirm_tenant" required autocomplete="off"></label><label>理由 <select name="reason_code"><option value="CONSENT_WITHDRAWN">同意の撤回</option><option value="SERVICE_TERMINATED">契約の終了</option></select></label><button type="submit" class="danger">この顧客の接続を停止する</button></form>`;
    return render('接続先の概要',content,'overview');
  }
  if(relative==='/audit') {
    const auditDevice=guard('audit.read',{resourceAlias:'d'}),installationAudit=guard('audit.read');
    const auditWhere={sql:`(EXISTS(SELECT 1 FROM devices d WHERE d.tenant_id=a.tenant_id AND (d.device_id=a.resource_id OR EXISTS(SELECT 1 FROM enrollments e WHERE e.tenant_id=d.tenant_id AND e.device_id=d.device_id AND e.enrollment_id=a.resource_id)) AND (${auditDevice.sql}))
      OR (substr(a.resource_id,1,?)=? AND (${installationAudit.sql})))`,args:[...auditDevice.args,(prefix+'/').length,prefix+'/',...installationAudit.args]};
    const audits=await repo.rows(s.tenant,`SELECT a.action,a.resource_id,a.result,a.created_at FROM audit_events a WHERE a.tenant_id=? AND ${auditWhere.sql} ORDER BY a.created_at DESC LIMIT 100`,auditWhere.args);
    const integrity=await installScope('audit.read')?await auditIntegrityView(repo,s.tenant).catch(()=>null):null;
    const integrityPanel=integrity?panel('監査の整合',facts([['chain head（sha256）',{html:`<code>${escapeHTML(integrity.chain?.head_hash??'未連鎖')}</code>`}],['chain seq',integrity.chain?.seq??'—'],['未連鎖の行',integrity.pending_unlinked],['最新の署名digest',integrity.latest_digest?{html:`<code>${escapeHTML(integrity.latest_digest.head_hash)}</code>`}:'未発行']]),{id:'integrity'}):'';
    return render('監査',`${integrityPanel}${await installScope('audit.read')?heatmapPanel(await auditHeatmapRows(repo,s.tenant,now,auditWhere)):''}${auditTable(audits,'監査（許可対象の最新100件）')}`,'audit');
  }
  if(relative==='/enrollments') {
    const deviceRead=guard('fleet.read',{resourceAlias:'d'}),installRead=guard('fleet.read');
    const rows=await repo.rows(s.tenant,`SELECT e.enrollment_id,e.alias,e.state,e.fingerprint,e.device_id FROM enrollments e WHERE e.tenant_id=? AND e.installation_id=? AND e.environment=?
      AND e.state IN ('issued','claimed','admin_approved') AND ((e.device_id IS NULL AND (${installRead.sql})) OR EXISTS(SELECT 1 FROM devices d WHERE d.tenant_id=e.tenant_id AND d.device_id=e.device_id AND (${deviceRead.sql}))) ORDER BY e.issued_at DESC LIMIT 20`,[s.installation,s.environment,...installRead.args,...deviceRead.args]);
    let content='';
    if(await canManage('fleet.manage'))content+='<h2>登録コードの発行</h2>'+form(prefix+'/admin/v1/enrollments','<label>管理用の別名（患者情報を含めない） <input name="alias" maxlength="40" required autocomplete="off"></label>','登録コードを発行する');
    content+=`<h2>承認待ち</h2>${rows.length?'':'<p class="empty">承認待ちはありません。</p>'}`;
    for(const row of rows) {
      content+=`<article><h3>${escapeHTML(row.alias)} ${pill('warning',label(row.state))}</h3><p class="meta">登録ID <code>${escapeHTML(row.enrollment_id)}</code></p>`;
      if(row.fingerprint&&row.device_id&&await canManage('fleet.manage',row.device_id))content+=`<p>Macの表示と照合するfingerprint <code>${escapeHTML(row.fingerprint.slice(0,16))}</code></p>`+actions([
        form(prefix+'/admin/v1/enrollments/approve',hidden('enrollment_id',row.enrollment_id)+'<label>fingerprint <input name="fingerprint" pattern="[0-9a-f]{16}" minlength="16" maxlength="16" required autocomplete="off"></label>','一致を確認して承認する'),
        form(prefix+'/admin/v1/enrollments/reject',hidden('enrollment_id',row.enrollment_id)+`<p>端末 <code>${escapeHTML(row.device_id)}</code> の登録と全credentialを失効します。</p>`,'この登録を拒否する',true)]);
      content+='</article>';
    }
    return render('端末登録',content,'enrollments');
  }
  if(match?.[2]==='inventory') {
    const value=await inventoryView(s,readRepo,device,now),snapshot=value.snapshot;
    const policy=await readRepo.one(s.tenant,'SELECT public_packages,enabled FROM inventory_policies WHERE tenant_id=? AND device_id=?',[device]);
    let content=`${deviceHub(env,prefix,device,'inventory',deviceView(devices[0],now))}`;
    content+=`<h2>構成</h2>${snapshot?`${facts([['状態',snapshot.health],['取得時刻',jst(snapshot.fetched_at)],['実行環境',`${snapshot.runtime.mode} / Python ${snapshot.runtime.python_version}`],['構成hash',codeCell(snapshot.hash)]])}${packageTable(snapshot.packages)}`:'<p class="empty">構成は未取得です。</p>'}`;
    content+=`<h2>情報源</h2>${sourceTable(value.sources)}<h2>検出結果</h2>${findingTable(value.findings.map(f=>[f.source_id,cveAliases(f),f.package?.name,f.version,f.applies_to_current_inventory?'現在':'過去／未照合',f.version_match,f.exposure,f.intel_health,kevStatus(f),f.resolution]))}`;
    if(await canManage('inventory.manage',device))content+=`<h2>公開パッケージの取得許可</h2><p class="meta">公開と確認した名前だけを指定します。Mac側の同意も必要です。</p><form data-api="${prefix}/admin/v1/inventory/policy" data-inventory="true">${hidden('device_id',device)}${hidden('consent_revision',INVENTORY_CONSENT)}<label>公開PyPIパッケージ名（半角カンマ区切り） <input name="public_packages" required value="${escapeHTML(policy?JSON.parse(policy.public_packages).join(','):'')}"></label><label>取得許可 <select name="enabled"><option value="false"${!policy?.enabled?' selected':''}>停止</option><option value="true"${policy?.enabled?' selected':''}>許可</option></select></label><button type="submit">保存</button></form>`;
    return render('構成と脆弱性',content,'devices');
  }
  if(match?.[2]==='history')return render('端末の履歴',historyContent(deviceHub(env,prefix,device,'history',deviceView(devices[0],now)),await historyView(s,readRepo,device,devices[0],now),now),'devices');
  if(match?.[2]==='telemetry') {
    const v=await telemetryView(s,readRepo,device);
    return render('端末テレメトリ',telemetryContent(deviceHub(env,prefix,device,'telemetry',deviceView(devices[0],now)),v,now),'devices');
  }
  const view=deviceView(devices[0],now);
  let content=`${deviceHub(env,prefix,device,'detail',view)}${deviceFactGroups(view,now)}${await canRead('export.read',device)?`<p><a href="${prefix}/devices/${escapeHTML(device)}/export">${icon('download')}構成・脆弱性データ（JSON）</a></p>`:''}`;
  const notificationPolicy=await readRepo.one(s.tenant,'SELECT target_id,enabled FROM notification_policies WHERE tenant_id=? AND device_id=?',[device]);
  const notices=await readRepo.rows(s.tenant,`SELECT n.notice_id,n.state,n.last_code,n.created_at,n.updated_at,t.alternate_ref FROM notification_outbox n
    JOIN notification_targets t ON t.tenant_id=n.tenant_id AND t.target_id=n.target_id WHERE n.tenant_id=? AND n.device_id=? ORDER BY n.created_at DESC,n.notice_id LIMIT 20`,[device]);
  const noticeStates={pending:'未達（送信待ち）',dispatching:'結果確認中',accepted:'送信先受付（既読未確認）',failed:'未達（代替連絡が必要）',unknown:'結果不明',canceled:'取消済み'};
  content+=`<h2>脆弱性の通知</h2>${notices.length?`<ul>${notices.map(n=>`<li>${escapeHTML(noticeStates[n.state]??'未確認')} / ${escapeHTML(jst(n.updated_at))}${n.state!=='accepted'?` / 代替連絡の合意参照: ${escapeHTML(n.alternate_ref)}`:''}</li>`).join('')}</ul>`:'<p class="empty">通知履歴はありません。</p>'}`;
  if(env.NOTIFICATIONS_ENABLED==='true'&&await canManage('notification.send',device)) {
    const targets=await readRepo.rows(s.tenant,`SELECT t.target_id,t.alternate_ref FROM notification_targets t JOIN tenant_contracts c ON c.tenant_id=t.tenant_id AND c.notification_ref=t.notification_ref
      WHERE t.tenant_id=? AND t.installation_id=? AND t.environment=? AND (t.device_id IS NULL OR t.device_id=?) AND t.enabled=1 ORDER BY t.target_id`,[s.installation,s.environment,device]);
    if(targets.length)content+=`<form data-api="${prefix}/admin/v1/notifications/policy" data-notification="true">${hidden('device_id',device)}${hidden('consent_revision',NOTIFICATION_CONSENT)}<label>合意済み通知先 <select name="target_id">${targets.map(target=>`<option value="${escapeHTML(target.target_id)}"${notificationPolicy?.target_id===target.target_id?' selected':''}>${escapeHTML(target.target_id)}</option>`).join('')}</select></label><label>通知 <select name="enabled"><option value="false"${!notificationPolicy?.enabled?' selected':''}>停止</option><option value="true"${notificationPolicy?.enabled?' selected':''}>許可</option></select></label><button type="submit">保存</button></form>`;
    else content+='<p>合意済みの通知先は未登録です。</p>';
  }
  if(await canManage('fleet.manage',device))content+=`<h2>停止と失効</h2><p class="warning">停止後は新規登録が必要です。失効はこの端末の全鍵を無効にします。</p>`+actions(['suspend','revoke'].map(action=>form(prefix+'/admin/v1/devices/'+action,hidden('device_id',device)+'<label>対象IDを入力して確認 <input name="confirm_device_id" required autocomplete="off"></label>',action==='revoke'?'この端末を失効する':'この端末を停止する',action==='revoke')));
  return render('端末詳細',content,'devices');
}
// v3運用面(/auto)。enrollment提案・policy・publication・acceptanceを1画面に集約する。
// readはAutoRepository直接(global表はtenant bindしない)、mutationはscript側の
// data-autoフォームが契約どおりの多段呼出し(preview→approve等)を行う。
// 面別flagに応じて該当しない操作面は出さない。提案対象はconsole自身のscope
// (self operatorはself tenant)に限られる。backendのcommit guardが最終判定を担う。
const AUTO_ENROLLMENT_TONES={pending:'warning',active:'good',revoked:'neutral'};
async function autoOpsPage(env,s,repo,identity,now,csrf,nonce) {
  const auto=new AutoRepository(env.FLEET_DB,repo.now,{tenant:s.tenant,globalLimits:true});
  const rows=async(q,args=[])=>{const r=await auto.db.prepare(q).bind(...args).all();return r.results??r??[];};
  const enrollments=await rows(`SELECT e.*,d.alias FROM mcs_auto_enrollments e LEFT JOIN devices d ON d.device_id=e.device_id AND d.tenant_id=e.tenant_id
    WHERE e.tenant_id=? AND e.installation_id=? AND e.environment=? ORDER BY e.updated_at DESC LIMIT 100`,[s.tenant,s.installation,s.environment]);
  const policies=await rows('SELECT * FROM mcs_auto_policy_versions ORDER BY policy_id,policy_revision DESC LIMIT 100');
  const activePolicies=policies.filter(p=>p.active===1&&(p.valid_until===null||p.valid_until>now)&&p.valid_from<=now);
  const publications=await rows(`SELECT p.publication_id,p.tag,p.phase,p.code_seq,p.lease_expires_at,p.created_at,r.suspend_epoch,
    json_extract(r.record_raw,'$.suspended') AS suspended,json_extract(r.record_raw,'$.last_github_observed_at') AS last_github_observed_at
    FROM mcs_auto_publications p LEFT JOIN mcs_auto_publication_records r ON r.publication_id=p.publication_id ORDER BY p.created_at DESC LIMIT 50`).catch(()=>[]);
  const acceptances=await rows('SELECT acceptance_id,tag,source_commit,created_at,json_extract(acceptance_raw,\'$.mode\') AS mode,json_extract(acceptance_raw,\'$.verdict\') AS verdict FROM mcs_auto_acceptances ORDER BY created_at DESC LIMIT 50').catch(()=>[]);
  const flagOn=name=>env[name]==='true';
  const sections=[];
  // --- enrollment提案 ---
  if(flagOn('MCS_AUTO_ENROLLMENT_ENABLED')){
    const eRows=enrollments.map(e=>[{
      html:`<code>${escapeHTML(e.device_id.slice(0,8))}</code> ${escapeHTML(e.alias??'')}`,sort:e.device_id},
      {html:pill(AUTO_ENROLLMENT_TONES[e.state]??'info',e.state),sort:e.state},
      e.enrollment_revision,
      e.consent_id?{html:'<code>'+escapeHTML(e.consent_id.slice(0,8))+'</code>',sort:e.consent_id}:'—',
      e.expires_at?whenCell(e.expires_at,now):'—',
      e.pilot_opt_in?'あり':'—']);
    // 提案は現行realmの行だけが対象(backendがREALM_EPOCH一致を要求)。旧realm行は表には残す。
    const eligible=enrollments.filter(e=>e.state!=='revoked'&&e.profile_sha256&&e.realm_epoch===env.REALM_EPOCH);
    const scopeOf=e=>({product:'hermes-mcs',tenant:e.tenant_id,installation:e.installation_id,device_id:e.device_id,realm_epoch:e.realm_epoch,environment:e.environment,stream_id:e.stream_id});
    const options=eligible.map(e=>`<option value="${escapeHTML(e.device_id)}" data-scope="${escapeHTML(JSON.stringify(scopeOf(e)))}" data-profile="${escapeHTML(e.profile_sha256)}" data-revision="${e.enrollment_revision}">${escapeHTML(e.alias??e.device_id.slice(0,8))}（${escapeHTML(e.state)} / rev ${e.enrollment_revision}）</option>`).join('');
    const policyOptions=activePolicies.map(p=>`<option value="${escapeHTML(p.policy_id)}" data-sha="${escapeHTML(p.policy_sha256)}" data-expires="${p.valid_until??''}">${escapeHTML(p.policy_id.slice(0,8))} rev ${p.policy_revision}${p.valid_until?`（${escapeHTML(jst(p.valid_until).slice(0,11))}まで）`:''}</option>`).join('');
    const weekdays=['日','月','火','水','木','金','土'];
    const proposalForm=eligible.length&&activePolicies.length?`<form data-auto="enroll-propose" data-api="/admin/v3/mcs/enrollments/propose">
<label>対象端末（enrollment登録済み） <select name="device" data-auto-device required>${options}</select></label>
<label>適用するrollout policy <select name="policy" data-auto-policy required>${policyOptions}</select></label>
<label>同意の期限（JST） <input name="consent_expires" type="datetime-local" required></label>
<p class="meta">保守窓 — 選択した曜日すべてに同じ時刻帯が適用されます。</p><div class="choices" role="group" aria-label="保守窓の曜日">${weekdays.map((w,i)=>`<label><input type="checkbox" name="wd${i}"${i===2?' checked':''}> ${w}</label>`).join('')}</div>
<label>保守窓の開始 <input name="win_start" type="time" value="02:00" required></label><label>保守窓の終了 <input name="win_end" type="time" value="04:00" required></label>
<label>タイムゾーン <input name="timezone" value="Asia/Tokyo" pattern="[A-Za-z0-9_+/-]+" maxlength="64" required></label>
<label>準備の最大秒数/回 <input name="max_prepare_seconds" type="number" min="1" max="120" value="60" required></label>
<label>準備回数/24h <input name="max_prepare_attempts_24h" type="number" min="1" max="3" value="2" required></label>
<label>準備秒数計/24h <input name="max_prepare_seconds_24h" type="number" min="1" max="360" value="120" required></label>
<label><input type="checkbox" name="early_adopter"> pilot opt-in（early adopter）として提案する</label>
<button type="submit">enrollmentを提案する</button></form>`
      :`<p class="empty">${eligible.length?'':'提案可能なenrollment（profile登録済み・未失効）がありません。'}${activePolicies.length?'':'有効なrollout policyがありません。先にpolicyを承認してください。'}</p>`;
    sections.push(panel('enrollment（端末の自動更新登録）',
      `${table({caption:`enrollment（${enrollments.length}件）`,columns:[{label:'端末'},{label:'状態'},{label:'rev',num:true},{label:'同意'},{label:'同意期限'},{label:'pilot'}],rows:eRows,empty:'v3 enrollmentはまだありません。provision auto bundleの導入後に登録されます。'})}
<h3>enrollmentの提案</h3><p class="meta">提案すると端末へ確認previewが届き、Mac側で人が確認して初めて同意が有効になります。提案の確認有効期は5分です。</p>${proposalForm}`,
      {id:'auto-enrollments',icon:'enroll'}));
  }
  // --- policy ---
  if(flagOn('MCS_ROLLOUT_ENABLED')){
    const pRows=policies.map(p=>[{
      html:`<code>${escapeHTML(p.policy_id.slice(0,8))}</code>`,sort:p.policy_id},
      p.policy_revision,
      {html:pill(p.active===1?(p.valid_until===null||p.valid_until>now?'good':'neutral'):'neutral',p.active===1?'active':'inactive'),sort:p.active},
      {html:`<code>${escapeHTML(p.policy_sha256.slice(0,12))}…</code>`,sort:p.policy_sha256},
      jst(p.valid_from),p.valid_until?jst(p.valid_until):'—']);
    const revokeForms=activePolicies.map(p=>`<form data-auto="policy-revoke" data-api="/admin/v3/mcs/policies/revoke" data-policy="${escapeHTML(p.policy_raw)}" data-sha="${escapeHTML(p.policy_sha256)}" data-revision="${p.policy_revision}"><button type="submit" class="danger"><code>${escapeHTML(p.policy_id.slice(0,8))}</code> rev ${p.policy_revision} を失効させる</button></form>`);
    sections.push(panel('rollout policy',
      `${table({caption:`policy版（${policies.length}件）`,columns:[{label:'policy'},{label:'rev',num:true},{label:'状態'},{label:'sha256'},{label:'有効開始'},{label:'有効期限'}],rows:pRows,empty:'policyはまだありません。'})}
<h3>新しいpolicyの承認</h3><p class="meta">検収済みのpolicy文書（JSON）を貼り付けます。previewで改訂番号・有効期を照合してから承認します。policy_revisionは現行+1が必要です。</p>
<form data-auto="policy-approve" data-api="/admin/v3/mcs/policies/approve"><label>policy文書（mcs.rollout-policy.v3 のJSON） <textarea name="policy_json" rows="10" required spellcheck="false" placeholder='{"schema_version":"mcs.rollout-policy.v3",…}'></textarea></label><button type="submit">previewして承認する</button></form>
${revokeForms.length?`<h3>現行policyの失効</h3><p class="warning">失効すると新規rolloutとenrollment提案を止めます。進行中のrolloutは別途停止が必要です。</p>${actions(revokeForms)}`:''}`,
      {id:'auto-policies',icon:'check',description:'preview→確定の2段です。previewは5分で切れ、確定時に現行revisionを再照合します。'}));
  }
  // --- publication ---
  if(flagOn('MCS_PUBLICATION_ENABLED')){
    const pubRows=publications.map(p=>[{
      html:`<code>${escapeHTML(p.publication_id.slice(0,8))}</code>`,sort:p.publication_id},
      escapeHTML(p.tag),
      {html:pill(p.phase==='registered'?'good':'info',p.phase),sort:p.phase},
      p.code_seq,
      {html:p.suspended?pill('critical','停止中'):pill('good','供用中'),sort:p.suspended?1:0},
      p.last_github_observed_at?whenCell(p.last_github_observed_at,now):'—',
      {html:`<form data-auto="publication" data-api="/admin/v3/mcs/publications/${escapeHTML(p.publication_id)}/${p.suspended?'resume':'suspend'}"><button type="submit"${p.suspended?'':' class="danger"'}>${p.suspended?'供用を再開する':'供用を停止する'}</button></form>`,sort:0}]);
    sections.push(panel('publication（GitHub由来のrelease登録）',
      `${table({caption:`publication（${publications.length}件）`,id:'auto-pub-table',columns:[{label:'publication'},{label:'tag'},{label:'phase'},{label:'seq',num:true},{label:'供用'},{label:'GitHub再照合'},{label:'操作'}],rows:pubRows,empty:'publicationはまだありません。'})}
<p class="meta">停止は公開済みreleaseの新規選択を直ちに拒否します。GitHub再照合でdraft化・immutable解除・asset差異を検出した場合も自動で停止されます（auditを確認）。再開は原因解消後だけ行ってください。</p>`,
      {id:'auto-publications',icon:'rollout'}));
    const aRows=acceptances.map(a=>[{html:`<code>${escapeHTML(a.acceptance_id.slice(0,8))}</code>`,sort:a.acceptance_id},escapeHTML(a.tag),{html:`<code>${escapeHTML((a.source_commit??'').slice(0,12))}</code>`,sort:a.source_commit},escapeHTML(a.mode??'—'),escapeHTML(a.verdict??'—'),whenCell(a.created_at,now)]);
    sections.push(panel('受入票（release acceptance）',
      `${table({caption:`受入票（${acceptances.length}件）`,columns:[{label:'acceptance'},{label:'tag'},{label:'commit'},{label:'mode'},{label:'verdict'},{label:'登録'}],rows:aRows,empty:'受入票はまだありません。'})}
<h3>受入票の登録</h3><p class="meta">試験系が発行した受入票（mcs.release-acceptance.v3 のJSON）を貼り付けます。登録時に中央が署名envelopeを発行します。</p>
<form data-auto="acceptance" data-api="/admin/v3/mcs/acceptances/register"><label>受入票JSON <textarea name="acceptance_json" rows="8" required spellcheck="false" placeholder='{"schema_version":"mcs.release-acceptance.v3",…}'></textarea></label><button type="submit">受入票を登録する</button></form>`,
      {id:'auto-acceptances',icon:'check'}));
  }
  if(!sections.length)return page('自動更新の運用','<p class="empty">v3自動更新の面別flagが有効ではないため、操作面はありません。runbookの配備順に従ってflagを開いてください。</p>',csrf,nonce,'',{env,active:'auto',updatedAt:jst(now)});
  return page('自動更新の運用',`${note('操作の順序','<ol><li>policyを承認します（新規は revision 1）。</li><li>enrollmentを提案し、Mac側で人が確認します。</li><li>publisherがpublicationを登録し、受入票が揃います。</li><li><a href="/rollouts">段階配信</a>でrolloutを作成し、stageを進めます。</li></ol>')}${sections.join('')}`,csrf,nonce,'',{env,active:'auto',updatedAt:jst(now)});
}
/** 端末詳細・顧客面共通のread-only表示。auto表が無いDBでは空を返す。 */
async function autoDevicePanel(auto,tenant,deviceId,now) {
  const rows=await auto.db.prepare('SELECT * FROM mcs_auto_enrollments WHERE tenant_id=? AND device_id=? ORDER BY updated_at DESC LIMIT 5').bind(tenant,deviceId).all().then(r=>r.results??r??[]).catch(()=>[]);
  if(!rows.length)return '';
  const ops=await auto.db.prepare(`SELECT phase,COUNT(*) AS c,MAX(updated_at) AS latest FROM mcs_auto_operations WHERE tenant_id=? AND device_id=? GROUP BY phase ORDER BY latest DESC LIMIT 6`).bind(tenant,deviceId).all().then(r=>r.results??r??[]).catch(()=>[]);
  const items=rows.map(e=>`<li>${pill(AUTO_ENROLLMENT_TONES[e.state]??'info',e.state)} rev ${e.enrollment_revision} · 同意${e.consent_id?'あり':'なし'}${e.expires_at?` · 期限 ${escapeHTML(jst(e.expires_at))}`:''}${e.pilot_opt_in?' · pilot':''} <span class="meta">realm <code>${escapeHTML(e.realm_epoch.slice(0,12))}</code></span></li>`).join('');
  const opText=ops.length?`<ul>${ops.map(o=>`<li><code>${escapeHTML(o.phase)}</code>: ${o.c}件 <span class="meta">（最新 ${escapeHTML(jst(o.latest))}）</span></li>`).join('')}</ul>`:'<p class="meta">operationはまだありません。</p>';
  return `<h2>自動更新（v3）</h2><ul>${items}</ul>${opText}`;
}
// R5/C7: 自動更新rolloutのConsole面。readはautoAdminMutation経由でAPIと同一の
// realm/権限検査を通し、mutationはdata-rolloutフォームがscript側でpreview→actionの
// 2段呼出しを行う。exclude_unstartedはassignment指定が必要なため本画面では出さない。
const ROLLOUT_STAGES=['self','pilot','pct10','pct50','general'];
const ROLLOUT_TONES={draft:'info',active:'good',awaiting_approval:'warning',paused:'warning',cancelling:'critical',cancelled:'neutral',completed:'neutral'};
const ROLLOUT_REASONS={activate_self:'STAGE_ACCEPTED',advance:'STAGE_ACCEPTED',pause:'OPERATOR_PAUSE',resume:'CAUSE_RESOLVED',cancel:'ROLLOUT_CANCELLED'};
// actionは契約のenum、routeは管理APIの経路名。両者が違うものだけを挙げる。
const ROLLOUT_ROUTES={activate_self:'activate',exclude_unstarted:'exclude-unstarted'};
const rolloutNonce=()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),b=>b.toString(16).padStart(2,'0')).join('');
async function rolloutPage(env,s,repo,identity,id,now,csrf,nonce) {
  const call=(route,body)=>autoAdminMutation(route,body,env,s,repo,identity,id,now).then(r=>r.data);
  const read=async rolloutId=>call('/admin/v3/mcs/rollouts/read',{schema_version:'mcs.rollout-read-request.v3',
    request_id:crypto.randomUUID(),request_nonce:rolloutNonce(),rollout_id:rolloutId,cursor:null,limit:50});
  const auto=new AutoRepository(env.FLEET_DB,repo.now,{tenant:s.tenant,globalLimits:true});
  const rows=async(q,args=[])=>{const r=await auto.db.prepare(q).bind(...args).all();return r.results??r??[];};
  if(id===null){
    const data=await read(null);
    const items=data.items??[];
    const body=`${items.length>8?filterBox({target:'rollout-table',label:'rolloutを絞り込み',placeholder:'ID・段階・状態'}):''}${table({caption:`rollout（${items.length}件）`,id:'rollout-table',sortable:true,columns:[{label:'rollout'},{label:'段階'},{label:'状態'},{label:'対象テナント',num:true},{label:'確認済み',num:true},{label:'結果不明',num:true},{label:'revision',num:true},{label:'停止理由'}],
      rows:items.map(v=>[{html:`<a href="/rollouts/${escapeHTML(v.rollout_id)}" data-search-item="${escapeHTML(v.rollout_id.slice(0,8))}" data-search-group="rollout"><code>${escapeHTML(v.rollout_id.slice(0,8))}</code></a>`,sort:v.rollout_id},v.stage,{html:pill(ROLLOUT_TONES[v.status]??'info',v.status),sort:v.status},v.counters?.customer_total??0,v.counters?.verified??0,v.counters?.unknown??0,v.revision,v.pause_reason??'—']),empty:'rolloutはまだありません。'})}`;
    // rollout作成: registeredかつ未停止のpublicationと有効なpolicyの組から作る。
    // scopeはpublication側が正本で、選択肢のdata属性へ中央記録値を載せる。
    const pubs=await rows(`SELECT p.publication_id,p.tag,p.product,p.trust_domain,p.environment,p.stream_id,p.code_seq,
      json_extract(r.record_raw,'$.suspended') AS suspended FROM mcs_auto_publications p
      LEFT JOIN mcs_auto_publication_records r ON r.publication_id=p.publication_id
      WHERE p.phase='registered' ORDER BY p.created_at DESC LIMIT 50`).catch(()=>[]);
    const policyRows=await rows('SELECT * FROM mcs_auto_policy_versions WHERE active=1 ORDER BY policy_id,policy_revision DESC LIMIT 50').catch(()=>[]);
    const activePolicyRows=policyRows.filter(p=>(p.valid_until===null||p.valid_until>now)&&p.valid_from<=now);
    const pubOptions=pubs.filter(p=>!p.suspended).map(p=>`<option value="${escapeHTML(p.publication_id)}" data-scope="${escapeHTML(JSON.stringify({product:p.product,environment:p.environment,trust_domain:p.trust_domain,stream_id:p.stream_id}))}">${escapeHTML(p.tag)}（seq ${p.code_seq} · ${escapeHTML(p.publication_id.slice(0,8))}）</option>`).join('');
    const createPolicyOptions=activePolicyRows.map(p=>`<option value="${escapeHTML(p.policy_id)}" data-sha="${escapeHTML(p.policy_sha256)}" data-revision="${p.policy_revision}">${escapeHTML(p.policy_id.slice(0,8))} rev ${p.policy_revision}</option>`).join('');
    const createForm=pubOptions&&createPolicyOptions?`<form data-auto="rollout-create" data-api="/admin/v3/mcs/rollouts/create">
<label>対象publication <select name="publication" data-create-publication required>${pubOptions}</select></label>
<label>適用policy <select name="policy" data-create-policy required>${createPolicyOptions}</select></label>
<label>pilot tenant（半角カンマ区切り・無ければ空） <input name="pilot_tenants" autocomplete="off" placeholder="tenant-a,tenant-b"></label>
<button type="submit">rolloutを作成する（draft）</button></form>`
      :`<p class="empty">${pubOptions?'':'供用中のregistered publicationがありません。'}${createPolicyOptions?'':'有効なpolicyがありません。'}<a href="/auto">自動更新の運用</a>でpolicyとpublicationを確認してください。</p>`;
    return page('自動更新rollout',`${panel('rollout一覧',body,{id:'rollouts',icon:'rollout'})}${panel('rolloutの作成',`<p class="meta">作成時点で割当cohortが固定されます。作成後はdraftで、self stageの有効化は詳細画面で行います。対象tenantが無いcohortでは新規対象0件の明示skipが必要です。</p>${createForm}`,{id:'rollout-create',icon:'check'})}`,csrf,nonce,'',{env,active:'rollouts',updatedAt:jst(now)});
  }
  if(!uuid(id))throw new HttpError(400,'INVALID_FIELDS');
  const data=await read(id);
  const v=(data.items??[])[0];
  if(!v)return page('自動更新rollout','<p class="empty">対象のrolloutが見つかりません。</p>',csrf,nonce,'',{env,active:'rollouts',updatedAt:jst(now)});
  const row=await auto.db.prepare('SELECT * FROM mcs_rollouts WHERE rollout_id=?').bind(id).first();
  let evaluation=null,policyError=null;
  try{const {policy}=await activePolicy(auto,row,now);evaluation=await stageEvaluation(auto,row,policy,now);}
  catch(e){if(e instanceof HttpError)policyError=e.code;else throw e;}
  const waves=await rows('SELECT stage,wave_index,state,revision,soak_until FROM mcs_rollout_waves WHERE rollout_id=? ORDER BY CASE stage WHEN \'self\' THEN 0 WHEN \'pilot\' THEN 1 WHEN \'pct10\' THEN 2 WHEN \'pct50\' THEN 3 ELSE 4 END,wave_index',[id]);
  const assigns=await rows(`SELECT assigned_stage,status,COUNT(*) AS c FROM mcs_rollout_assignments WHERE rollout_id=? GROUP BY assigned_stage,status ORDER BY assigned_stage,status`,[id]);
  const unresolved=await auto.db.prepare(`SELECT phase,COUNT(*) AS c FROM mcs_auto_operations WHERE rollout_id=? AND phase IN ('signing_reserved','grant_issued','started','reported','unknown') GROUP BY phase`).bind(id).all();
  const c=v.counters??{};
  const kpis=kpiRow([
    {label:'段階 / 状態',value:`${v.stage} / ${v.status}`,hint:`revision ${v.revision}`,tone:ROLLOUT_TONES[v.status]??'neutral',icon:'rollout'},
    {label:'対象テナント',value:c.customer_total??0,unit:'件',tone:'info',icon:'tenants'},
    {label:'確認済み',value:c.verified??0,unit:'件',tone:c.verified?'good':'neutral',icon:'check'},
    {label:'結果不明',value:c.unknown??0,unit:'件',tone:c.unknown?'critical':'good',icon:'alert'},
    {label:'健全',value:c.healthy??0,unit:'件',tone:'info',icon:'pulse'},
  ]);
  const stageIdx=ROLLOUT_STAGES.indexOf(row.current_stage),nextStage=stageIdx>=0?ROLLOUT_STAGES[stageIdx+1]??null:null;
  const pilotEx=await pilotMinimumException(auto,id,nextStage);
  const pilotExText=pilotEx?`pilot ${pilotEx.pilot}件が10%下限 ${pilotEx.floor}件を超過（customer tenant ${pilotEx.tenants}件）。pct10の累積対象はpilot集合のみで新規non-pilot追加は0件です。`:null;
  const act=(action,label,opts={})=>`<form data-api="/admin/v3/mcs/rollouts/${ROLLOUT_ROUTES[action]??action}" data-rollout="${action}" data-rollout-id="${escapeHTML(id)}" data-rev="${v.revision}" data-hrev="${v.health_revision}" data-epoch="${v.authorization_epoch}" data-reason="${opts.reason??ROLLOUT_REASONS[action]??'STAGE_ACCEPTED'}"${opts.stage?` data-stage="${opts.stage}"`:''}${opts.assignments?` data-assignments="${escapeHTML(opts.assignments)}"`:''}>${opts.extra??''}<button type="submit"${opts.danger?' class="danger"':''}>${label}</button></form>`;
  const actionForms=[];
  if(v.status==='draft')actionForms.push(act('activate_self','self stageを有効化'));
  if(v.status==='active'||v.status==='awaiting_approval'){
    // 新規対象0件で新規成功件数だけが不足するstageは、理由をNO_NEW_TARGETSにした明示skipでだけ進む。
    const skip=v.status==='active'&&evaluation!==null&&stageSkippable(evaluation);
    if(nextStage)actionForms.push(act('advance',skip?`新規対象0件のstageを飛ばす（次: ${nextStage}）`:`次stage（${nextStage}）へ進める`,{stage:nextStage,reason:skip?'NO_NEW_TARGETS':undefined,
      extra:pilotExText?`<label class="meta"><input type="checkbox" required> pilot_minimum_exceptionを確認しました — ${escapeHTML(pilotExText)}</label>`:undefined}));
    actionForms.push(act('pause','一時停止する'),act('cancel','中止する',{danger:true}));
  }
  if(v.status==='paused')actionForms.push(act('resume','再開する（原因解消が前提）'),act('cancel','中止する',{danger:true}));
  const blockers=evaluation?(evaluation.blockers.length?`<ul>${evaluation.blockers.map(b=>`<li><code>${escapeHTML(b)}</code></li>`).join('')}</ul>`:'<p>阻害要因はありません。</p>'):`<p class="warning">評価不可: ${escapeHTML(policyError??'unknown')}</p>`;
  const waveRows=waves.length?`<div class="scroll"><table><thead><tr><th>stage</th><th>wave</th><th>state</th><th>revision</th><th>soak_until</th></tr></thead><tbody>${waves.map(w=>`<tr><td>${escapeHTML(w.stage)}</td><td>${escapeHTML(w.wave_index)}</td><td>${pill(w.state==='active'?'good':w.state==='completed'?'neutral':w.state==='soaking'?'info':'warning',w.state)}</td><td>${escapeHTML(w.revision)}</td><td>${escapeHTML(w.soak_until?jst(w.soak_until):'—')}</td></tr>`).join('')}</tbody></table></div>`:'<p class="empty">waveはまだありません。</p>';
  const assignRows=assigns.length?`<div class="scroll"><table><thead><tr><th>stage</th><th>status</th><th>件数</th></tr></thead><tbody>${assigns.map(a=>`<tr><td>${escapeHTML(a.assigned_stage)}</td><td>${escapeHTML(a.status)}</td><td>${escapeHTML(a.c)}</td></tr>`).join('')}</tbody></table></div>`:'<p class="empty">assignmentはまだありません。</p>';
  const unRows=(unresolved.results??unresolved??[]).length?`<ul>${(unresolved.results??unresolved??[]).map(u=>`<li><code>${escapeHTML(u.phase)}</code>: ${escapeHTML(u.c)}件</li>`).join('')}</ul>`:'<p>未解決operationはありません。</p>';
  return page('自動更新rollout詳細',`${entityHeader({title:`rollout ${id.slice(0,8)}`,pills:[[ROLLOUT_TONES[v.status]??'info',v.status],['info',v.stage]],meta:{html:`<code>${escapeHTML(id)}</code> · <a href="/rollouts">rollout一覧</a>`}})}${kpis}
<div class="grid-2">${panel('状態',facts([['rollout_id',codeCell(id)],['publication',codeCell(v.publication_id)],['stage',v.stage],['status',v.status],['revision',v.revision],['health_revision',v.health_revision],['authorization_epoch',v.authorization_epoch],['cohort_sha256',v.cohort_sha256?codeCell(v.cohort_sha256.slice(0,16)+'…'):'未seal'],['pause理由',v.pause_reason??'—'],['policy_sha256',codeCell(v.policy_sha256.slice(0,16)+'…')]]),{id:'state',icon:'info'})}${panel('昇格評価（blockers）',blockers,{id:'evaluation',icon:'check',description:'ROL06のread-only評価です。preview/actionと同じ判定を使います。'})}</div>
${pilotExText?panel('pilot_minimum_exception',`<p class="warning">${escapeHTML(pilotExText)}</p>`,{id:'pilot-exception'}):''}
${panel('操作',actionForms.length?actions(actionForms):'<p class="empty">この状態で実行できる操作はありません。</p>',{id:'actions',icon:'flag'})}
${panel('wave',waveRows,{id:'waves',icon:'rollout'})}
<div class="grid-2">${panel('assignment集計',assignRows,{id:'assignments'})}${panel('未解決operation',unRows,{id:'unresolved'})}</div>`,csrf,nonce,'',{env,active:'rollouts',updatedAt:jst(now)});
}
export function createConsole(clock=()=>Date.now(),fetcher=fetch,{observer=null}={}) {
  return {async fetch(request,env) {
    const id=crypto.randomUUID();
    try {
      const path=boundary(request,env,'CONSOLE_HOST');
      if(path==='/health'&&request.method==='GET')return response(200,{code:'ok'},id);
      if(path==='/tenants'||path.startsWith('/tenants/'))return await customerConsole(request,env,clock,fetcher,path,id);
      if(path==='/web/observations') {
        if(request.method!=='GET'||request.headers.has('range'))throw new HttpError(400,'UNKNOWN_ROUTE');
        if(env.WEB_ENABLED!=='true')throw new HttpError(403,'WEB_SCOPE_DENIED');
        const identity=await verifiedAccessIdentity(request,env,clock(),fetcher);
        return await webObservationPage(env,scope(env),identity,clock);
      }
      const s=scope(env),base=new FleetRepository(env.FLEET_DB,clock,{globalLimits:env.CUSTOMER_ENABLED==='true'||env.REALM_EPOCH!==undefined}),now=clock(),identity=await accessIdentity(request,env,base,s.tenant,now,fetcher);
      const current=adminScopeGuard(env,s,identity);
      identity.guard={sql:`(${current.sql}) AND EXISTS(SELECT 1 FROM admin_memberships WHERE tenant_id=? AND issuer=? AND subject=? AND active=1 AND role='operator_owner')`,args:[...current.args,s.tenant,identity.issuer,identity.subject]};
      const repo=guardedRepository(base,identity.guard);
      if(request.method==='POST') {
        // Only the release root-chain route may carry up to 32 proofs; every other route keeps the 16 KiB reader.
        const {body,raw}=path.startsWith('/admin/v1/releases/')?await readReleaseJSON(request):await readJSON(request);const csrf=body?.csrf;if(body&&typeof body==='object')delete body.csrf;
        await verifyCSRF(request,env,identity,csrf,now,s.tenant);
        if(path.startsWith('/admin/v1/releases/')) {
          if(request.headers.has('range')||raw[0]===239&&raw[1]===187&&raw[2]===191)throw new HttpError(400,'INVALID_JSON');
          return response(200,await releaseAdminMutation(path,body,env,s,base,identity,id,now),id);
        }
        if(path.startsWith('/admin/v1/diagnostics/')) {
          if(request.headers.has('range')||raw[0]===239&&raw[1]===187&&raw[2]===191)throw new HttpError(400,'INVALID_JSON');
          return response(200,await diagnosticsAdminMutation(path,body,env,s,base,identity,id,now,{requestHash:await digest(raw)}),id);
        }
        if(path.startsWith('/admin/v1/provisioning/')) {
          if(request.headers.has('range')||raw[0]===239&&raw[1]===187&&raw[2]===191)throw new HttpError(400,'INVALID_JSON');
          const result=await provisionAdminMutation(path,body,env,s,base,identity,id,now,{requestHash:await digest(raw)});
          return response(result.status,result.data,id);
        }
        if(path.startsWith('/admin/v1/support/')) {
          if((path.startsWith('/admin/v1/support/restarts/')||path.startsWith('/admin/v1/support/configurations/')||path.startsWith('/admin/v1/support/releases/'))&&raw[0]===239&&raw[1]===187&&raw[2]===191)throw new HttpError(400,'INVALID_JSON');
          const result=await supportAdminMutation(path,body,env,s,base,identity,id,now,{requestHash:await digest(raw),request});return result instanceof Response?result:response(result.status,result.data,id);
        }
        if(path.startsWith('/admin/v3/mcs/')) {
          if(request.headers.has('range')||raw[0]===239&&raw[1]===187&&raw[2]===191)throw new HttpError(400,'INVALID_JSON');
          // R18: self operator向けv3 admin面。Access/MFA/CSRFは上流で済み、
          // policyのself+operator_owner+専用grant最終判定はhandlerのcommit guardが担う。
          const result=await autoAdminMutation(path,body,env,s,repo,identity,id,now);
          return contractResponse(result.status,result.data);
        }
        const result=await adminMutation(path,body,env,s,repo,identity,id,now);return response(result.status,result.data,id);
      }
      if(request.method!=='GET')throw new HttpError(400,'UNKNOWN_ROUTE');
      const diagnosticDevice=/^\/devices\/([0-9a-f-]{36})\/diagnostics$/.exec(path)?.[1];
      if(diagnosticDevice){if(request.headers.has('range')||!uuid(diagnosticDevice))throw new HttpError(400,'UNKNOWN_ROUTE');return await diagnosticsPage(env,s,base,identity,diagnosticDevice,now);}
      if(path==='/provisioning')return await provisioningPage(env,s,base,identity,now);
      if(path==='/support'||path.startsWith('/support/'))return await supportPage(env,s,base,identity,path,now);
      if(path==='/access'&&env.CUSTOMER_ENABLED!=='true')throw new HttpError(400,'UNKNOWN_ROUTE');
      if(['/','/devices','/enrollments','/audit','/rollouts','/auto','/access'].includes(path)||/^\/devices\/[0-9a-f-]{36}(?:\/(?:inventory|telemetry|history))?$/.test(path)||/^\/rollouts\/[0-9a-f-]{36}$/.test(path)) await repo.commit(s.tenant,id,now,'read','1=1',[],[],{admin:identity,audit:{action:'CONSOLE_VIEWED',resource:path==='/audit'?'audit':path==='/access'?'access':path==='/enrollments'?'enrollments':path==='/auto'?'auto':path.startsWith('/rollouts')?'rollouts':path==='/'?'overview':'devices'}});
      const csrf=await csrfToken(env,identity,now,s.tenant),nonce=crypto.randomUUID();
      // 顧客scopeと同じcard表示。横長tableは12列が潰れて読めないため使わない。
      const deviceTable=rows=>rows.length?`${rows.length>3?filterBox({target:'device-cards',label:'端末を絞り込み',placeholder:'別名・状態・版'}):''}${deviceCards(deviceItems(rows,now,''),{id:'device-cards'})}`:'<p class="empty">端末はまだ登録されていません。登録画面でコードを発行してください。</p>';
      if(path==='/') {
        const devices=await repo.rows(s.tenant,'SELECT * FROM devices WHERE tenant_id=? ORDER BY created_at DESC LIMIT 100');
        const pending=await repo.rows(s.tenant,"SELECT alias,state,issued_at FROM enrollments WHERE tenant_id=? AND state IN ('issued','claimed','admin_approved') ORDER BY issued_at DESC LIMIT 20");
        // Buckets use the DB's UTC calendar (repository.js date(unixepoch)).
        const day=new Date(now).toISOString().slice(0,10),month=day.slice(0,7);
        const limits=await repo.one(s.tenant,'SELECT fleet_day,device_day,fleet_month FROM request_limits WHERE tenant_id=?');
        const usage=await repo.rows(s.tenant,'SELECT resource,bucket,count FROM admission_usage WHERE tenant_id=? AND bucket IN (?,?)',[day,month]);
        const used=(resource,bucket)=>usage.find(u=>u.resource===resource&&u.bucket===bucket)?.count??0;
        const audits=await repo.rows(s.tenant,'SELECT action,resource_id,result,created_at FROM audit_events WHERE tenant_id=? ORDER BY created_at DESC LIMIT 10');
        // 14 UTC days ending today, same calendar as the request buckets above; missing days are shown as 0.
        const since=Date.parse(day+'T00:00:00Z')-13*86400000;
        const activity=await repo.rows(s.tenant,"SELECT date(created_at/1000,'unixepoch') AS bucket,count(*) AS count FROM audit_events WHERE tenant_id=? AND created_at>=? GROUP BY bucket",[since]);
        const points=Array.from({length:14},(_,k)=>{const bucket=new Date(since+k*86400000).toISOString().slice(0,10);return {bucket:bucket.slice(5),count:activity.find(a=>a.bucket===bucket)?.count??0};});
        const river=await auditRiver(repo,s.tenant,now);
        const views=devices.map(row=>deviceView(row,now));
        const active=views.filter(v=>v.registration==='active');
        const attention=views.filter(needsAttention);
        const fresh=k=>active.filter(v=>v.communication===k).length;
        const support=env.SUPPORT_ENABLED==='true',diagnostics=env.DIAGNOSTICS_ENABLED==='true',provisioning=env.PROVISION_ENABLED==='true',transfer=support&&env.SUPPORT_TRANSFER_ENABLED==='true';
        // Optional tables exist only where their migration and flag are both live, so each read follows its flag.
        // Every count is limited to this installation and environment, never the tenant alone.
        const counts=async(table,on=support,key='state')=>on?Object.fromEntries((await repo.rows(s.tenant,`SELECT ${key} AS state,count(*) AS n FROM ${table} WHERE tenant_id=? AND installation_id=? AND environment=? GROUP BY 1`,[s.installation,s.environment])).map(r=>[r.state,r.n])):{};
        const [cases,transfers,ops,restarts,configs]=await Promise.all([counts('support_cases'),
          // Readable only while available, undenied and within the content period; anything else available-but-closed is not green.
          counts('support_transfers',transfer,`CASE WHEN state='available' AND (deny_reason!='none' OR content_expires_at<=${Math.trunc(Number(now))}) THEN 'closed' ELSE state END`),
          counts('support_operations'),counts('support_restart_operations'),
          // A config slot still held after restored/expired/canceled means the writer end is not proven, so it stays in progress.
          counts('support_config_operations',support,"CASE WHEN slot_held=1 AND state IN ('restored','expired','canceled') THEN 'held' ELSE state END")]);
        // Unresolved = anything a person must still reconcile; expiry alone never resolves unknown/restore states, and applied/verified config is still awaiting restore.
        const opKinds=[['R4a 診断',ops],['R4b 再起動',restarts],['R4c-2 設定変更',configs]];
        const unresolved=opKinds.reduce((n,[,c])=>n+sumStates(c,OP_GROUPS[1][2]),0),inflight=opKinds.reduce((n,[,c])=>n+sumStates(c,OP_GROUPS[0][2]),0);
        const batches=diagnostics?(await repo.one(s.tenant,'SELECT count(*) AS n FROM diagnostic_batches WHERE tenant_id=? AND installation_id=? AND environment=? AND accepted_at>=?',[s.installation,s.environment,now-604800000]))?.n??0:0;
        const provisions=provisioning?(await repo.one(s.tenant,"SELECT count(*) AS n FROM provision_heads WHERE tenant_id=? AND installation_id=? AND environment=? AND state='active'",[s.installation,s.environment]))?.n??0:0;
        // mcs_rollouts/mcs_auto_operations are global auto-update tables; they exist only where the auto migrations ran, so the read follows the flag and the table check (same pattern as rollout.js health). These tables are not tenant-scoped, so read them through repo.db like rollout.js does.
        const rolloutReady=env.MCS_ROLLOUT_ENABLED==='true'&&Boolean(await repo.db.prepare("SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='mcs_rollouts'").first());
        const rolloutStats=rolloutReady?{statuses:(await repo.db.prepare('SELECT status,COUNT(*) AS n FROM mcs_rollouts GROUP BY status').all())?.results??[],
          unresolved:(await repo.db.prepare("SELECT COUNT(*) AS n FROM mcs_auto_operations WHERE phase IN ('signing_reserved','grant_issued','started','reported','unknown')").first())?.n??0}:null;
        const rolloutCount=status=>rolloutStats?rolloutStats.statuses.find(r=>r.status===status)?.n??0:0;
        const todo=[...attention.map(v=>{const r=attentionReasons(v);return {tone:v.communication==='offline'||v.process==='stopped'?'critical':'warning',status:r[0],title:v.alias,detail:r.slice(1).join(' / '),href:`/devices/${v.device_id}`,action:'詳細'};}),
          ...pending.map(e=>({tone:'warning',status:'承認待ち',title:e.alias,detail:`登録コード発行 ${jst(e.issued_at)}`,href:'/enrollments',action:'登録'})),
          ...(unresolved?[{tone:'critical',status:'結果不明・失敗',title:`支援操作 ${unresolved} 件`,detail:'再実行せず履歴を照合',href:'/support',action:'案件'}]:[]),
          ...(!limits?[{tone:'critical',status:'受付停止',title:'受付上限が未設定'}]:[])];
        if(rolloutStats){
          const waiting=rolloutCount('awaiting_approval')+rolloutCount('paused')+rolloutCount('cancelling');
          if(waiting)todo.push({tone:'warning',status:'段階配信',title:`rollout ${waiting}件が承認待ち・停止・中止処理中`,href:'/rollouts',action:'段階配信'});
          if(rolloutStats.unresolved)todo.push({tone:'critical',status:'結果不明',title:`更新operation ${rolloutStats.unresolved}件が未解決`,detail:'再実行せず照合',href:'/rollouts',action:'段階配信'});
        }
        const kpis=[{label:'有効な端末',value:active.length,unit:'台',hint:'上限1台',tone:active.length?'good':'neutral',icon:'devices',href:'/devices'},{label:'要確認の端末',value:attention.length,unit:'台',tone:attention.length?'warning':'good',icon:'alert',href:'/devices'},{label:'登録待ち',value:pending.length,unit:'件',tone:pending.length?'warning':'good',icon:'enroll',href:'/enrollments'},{label:'本日の受付',value:limits?used('fleet',day):'—',unit:limits?`/ ${limits.fleet_day} 件`:'',hint:`UTC ${day}`,tone:limits?'info':'critical',icon:'inbox'}];
        if(support)kpis.push({label:'開いている案件',value:cases.open??0,unit:'件',tone:'info',icon:'file',href:'/support'},{label:'支援操作（進行中）',value:inflight,unit:'件',tone:inflight?'warning':'good',icon:'support',href:'/support'},{label:'支援操作（結果不明・失敗）',value:unresolved,unit:'件',tone:unresolved?'critical':'good',icon:'support',href:'/support'});
        kpis.push(auditTrendKpi(points,'/audit'));
        if(diagnostics)kpis.push({label:'診断バッチ受領（7日）',value:batches,unit:'件',tone:'info',icon:'pulse'});
        if(provisioning)kpis.push({label:'有効な初回設定',value:provisions,unit:'件',tone:'info',icon:'provision',href:'/provisioning'});
        if(rolloutStats){const live=rolloutCount('active')+rolloutCount('awaiting_approval');kpis.push({label:'自動更新rollout',value:live,unit:'件',hint:rolloutStats.unresolved?`未解決operation ${rolloutStats.unresolved}件`:'進行中の配信',tone:rolloutStats.unresolved?'warning':'info',icon:'rollout',href:'/rollouts'});}
        const supportPanels=support?panel('支援操作の状態',`${opKinds.map(([name,c])=>statusBar({key:'ops',title:name,unit:'件',segments:OP_GROUPS.map(([g,t,states])=>({label:g,tone:t,value:sumStates(c,states)})),empty:`${name}の操作はありません。`})).join('')}`,{id:'support-ops',icon:'support'})
          +panel('案件と資料転送',`${statusBar({key:'cases',title:'サポート案件',unit:'件',segments:[['open','開いている','info'],['closed','終了','good'],['expired','期限切れ','neutral'],['canceled','取消','neutral']].map(([k,l,t])=>({label:l,tone:t,value:cases[k]??0})),empty:'案件はありません。'})}${!transfer?'':statusBar({key:'transfers',title:'R4c-1 資料転送',unit:'件',segments:[['受信・検証中','warning',['prepared','receiving','staged','validated','reconciling']],['閲覧可能','good',['available']],['取消・期限切れで閲覧不可','neutral',['closed']],['削除済み','neutral',['deleted']]].map(([l,t,states])=>({label:l,tone:t,value:sumStates(transfers,states)})),empty:'転送はありません。'})}<p><a href="/support">サポート案件 ${icon('arrow')}</a></p>`,{id:'support-cases',icon:'file'}):'';
        const rolloutPanel=rolloutStats?panel('自動更新の段階配信',`${statusBar({key:'rollouts',title:'rolloutの状態',unit:'件',segments:[['draft','下書き','info'],['active','配信中','good'],['awaiting_approval','承認待ち','warning'],['paused','一時停止','warning'],['cancelling','中止処理中','critical'],['cancelled','中止済み','neutral'],['completed','完了','neutral']].map(([k,l,t])=>({label:l,tone:t,value:rolloutCount(k)})),empty:'rolloutはまだありません。'})}${rolloutStats.unresolved?`<p class="warning">未解決の更新operationが ${rolloutStats.unresolved} 件あります。個別の照合が必要です。</p>`:''}<p><a href="/rollouts">段階配信 ${icon('arrow')}</a></p>`,{id:'rollouts',icon:'rollout'}):'';
        const telemetryPanel=await telemetryFleetPanel(env,s,repo,devices,now);
        return page('概要',`${statusBanner(todo,{stats:briefingStats({active:active.length,online:fresh('online'),points,limits,usedToday:used('fleet',day)})})}
${vitalStrip(vitalItems(views,'',now))}
${kpiRow(kpis)}
<div class="grid-2">${panel('要確認',attentionList(todo),{id:'attention',icon:'alert'})}${panel('通信の鮮度',statusBar({key:'freshness',title:'有効な端末の通信状態',segments:FRESHNESS.map(([k,l,t])=>({label:l,tone:t,value:fresh(k)})),empty:'有効な端末はありません。'}),{id:'freshness',icon:'signal'})}</div>
${riverPanel(river)}
${arrange([[unresolved?'critical':inflight?'warning':'good',supportPanels],[rolloutStats?.unresolved?'critical':rolloutStats&&rolloutCount('awaiting_approval')+rolloutCount('paused')+rolloutCount('cancelling')?'warning':'good',rolloutPanel],[quotaTone(limits,used('fleet',day)),`<div class="grid-2">${panel('受付量と上限',limits?`${meter({label:`本日（UTC ${day}）の受付`,used:used('fleet',day),limit:limits.fleet_day})}${meter({label:`今月（UTC ${month}）の受付`,used:used('fleet',month),limit:limits.fleet_month})}${facts([['端末ごとの1日上限',`${limits.device_day} 件`]])}`:'<p class="warning">上限が未設定のため、受付は停止しています。</p>',{id:'quota',icon:'inbox'})}${panel('監査の推移',activityChart({key:'audit',title:'監査イベント数（直近14日）',points}),{id:'activity',icon:'chart',description:'サーバー時刻のUTC日で集計します。'})}</div>`],['info',telemetryPanel]])}
<div class="grid-2">${panel('システムの状態',facts([['段階','R1（自社Mac 1台の状態監視）'],['環境',s.environment],['有効な端末',`${active.length} 台（上限1台）`],['要確認の端末',attention.length?attention.map(v=>v.alias).join('、'):'なし']]),{id:'system',icon:'info'})}${panel('有効な機能',featureFlags([{label:'サポート案件・支援操作',on:support},{label:'固定診断イベント',on:diagnostics},{label:'Web認証・権限の観測',on:env.WEB_ENABLED==='true'},{label:'端末テレメトリ',on:telemetryEnabled(env)},{label:'自動更新の段階配信',on:env.MCS_ROLLOUT_ENABLED==='true'},{label:'脆弱性の通知',on:env.NOTIFICATIONS_ENABLED==='true'}]),{id:'features',icon:'flag'})}</div>
${panel('端末',deviceTable(devices),{id:'devices',icon:'devices'})}
${panel('登録待ち',pending.length?`<ul>${pending.map(e=>`<li>${escapeHTML(e.alias)}: ${escapeHTML(label(e.state))}（発行 ${escapeHTML(jst(e.issued_at))}）</li>`).join('')}</ul><p><a href="/enrollments">登録画面 ${icon('arrow')}</a></p>`:'<p class="empty">登録待ちはありません。</p>',{id:'pending',icon:'enroll'})}
${panel('最近の監査（10件）',`${table({caption:'最近の監査（10件）',columns:[{label:'時刻'},{label:'操作'},{label:'対象'},{label:'結果'}],rows:audits.map(r=>[jst(r.created_at),r.action,r.resource_id,r.result]),empty:'監査の記録はありません。'})}<p><a href="/audit">すべて見る ${icon('arrow')}</a></p>`,{id:'audit',icon:'audit'})}`,csrf,nonce,'',{env,active:'overview',updatedAt:jst(now)});
      }
      if(path==='/devices') {
        const rows=await repo.rows(s.tenant,'SELECT * FROM devices WHERE tenant_id=? ORDER BY created_at DESC LIMIT 100');
        return page('端末一覧',deviceTable(rows),csrf,nonce,'',{env,active:'devices',updatedAt:jst(now)});
      }
      if(/^\/devices\/[0-9a-f-]{36}\/inventory$/.test(path)) {
        const device=path.split('/')[2],row=uuid(device)?await repo.device(s.tenant,device):null;if(!row)throw new HttpError(403,'SCOPE_DENIED');
        const v=await inventoryView(s,repo,device,now),snap=v.snapshot;
        const policy=await repo.one(s.tenant,'SELECT public_packages,enabled FROM inventory_policies WHERE tenant_id=? AND device_id=?',[device]);
        return page('構成と脆弱性',`${deviceHub(env,'',device,'inventory',deviceView(row,now))}
<h2>構成の取得</h2>${snap?`${facts([['状態',`${snap.health} / complete: ${escapeHTML(snap.complete)}`],['取得時刻',jst(snap.fetched_at)],['実行環境',`${snap.runtime.mode} / Python ${snap.runtime.python_version}`],['構成hash',codeCell(snap.hash)],['採取元の版',snap.source_revision]])}${packageTable(snap.packages)}<h3>固定版との不一致</h3>${snap.lock_discrepancies.length?`<ul>${snap.lock_discrepancies.map(p=>`<li>${escapeHTML(p.name)}: ${escapeHTML(p.kind)}（導入 ${escapeHTML(p.installed_version)} / 固定 ${escapeHTML(p.locked_version)}）</li>`).join('')}</ul>`:'<p>報告された不一致はありません。lock照合の完全性: '+snap.lock_complete+'</p>'}`:'<p class="empty">構成は未取得です。</p>'}
<h2>情報源</h2>${sourceTable(v.sources)}
<h2>検出結果</h2>${findingTable(v.findings.map(f=>[f.source_id,cveAliases(f),f.package?.name??'不明',f.version??'不明',f.applies_to_current_inventory?'現在の構成':'過去構成（再照合待ち）',f.version_match,f.exposure,f.intel_health,kevStatus(f),f.resolution]))}
<h2>公開パッケージの取得許可</h2><p class="meta">公開と確認した名前だけを指定します。Mac側の同意も必要です。</p><form data-api="/admin/v1/inventory/policy" data-inventory="true">${hidden('device_id',device)}${hidden('consent_revision',INVENTORY_CONSENT)}<label>公開PyPIパッケージ名（半角カンマ区切り） <input name="public_packages" required value="${escapeHTML(policy?JSON.parse(policy.public_packages).join(','):'')}"></label><label>取得許可 <select name="enabled"><option value="false"${!policy?.enabled?' selected':''}>停止</option><option value="true"${policy?.enabled?' selected':''}>許可</option></select></label><button type="submit">保存</button></form>`,csrf,nonce,'',{env,active:'devices',updatedAt:jst(now)});
      }
      if(/^\/devices\/[0-9a-f-]{36}\/history$/.test(path)) {
        const device=path.split('/')[2],row=uuid(device)?await repo.device(s.tenant,device):null;if(!row)throw new HttpError(403,'SCOPE_DENIED');
        return page('端末の履歴',historyContent(deviceHub(env,'',device,'history',deviceView(row,now)),await historyView(s,repo,device,row,now),now),csrf,nonce,'',{env,active:'devices',updatedAt:jst(now)});
      }
      if(/^\/devices\/[0-9a-f-]{36}\/telemetry$/.test(path)) {
        const device=path.split('/')[2],row=uuid(device)?await repo.device(s.tenant,device):null;if(!row)throw new HttpError(403,'SCOPE_DENIED');
        const v=await telemetryView(s,repo,device);
        return page('端末テレメトリ',telemetryContent(deviceHub(env,'',device,'telemetry',deviceView(row,now)),v,now),csrf,nonce,'',{env,active:'devices',updatedAt:jst(now)});
      }
      if(path.startsWith('/devices/')) {
        const device=path.slice(9);if(!uuid(device))throw new HttpError(400,'INVALID_FIELDS');
        const row=await repo.device(s.tenant,device);if(!row)throw new HttpError(403,'SCOPE_DENIED');const v=deviceView(row,now);
        const autoPanel=env.MCS_AUTO_ENABLED==='true'?await autoDevicePanel(new AutoRepository(env.FLEET_DB,repo.now,{tenant:s.tenant,globalLimits:true}),s.tenant,device,now):'';
        return page('端末詳細',`${deviceHub(env,'',device,'detail',v)}${deviceFactGroups(v,now)}${autoPanel}<h2>停止と失効</h2><p class="warning">停止後の再開は新規登録です。失効はこの端末の全鍵を無効にします。</p>${actions(['suspend','revoke'].map(action=>form('/admin/v1/devices/'+action,hidden('device_id',device)+`<label>対象IDを入力して確認 <input name="confirm_device_id" required autocomplete="off"></label>`,action==='revoke'?'この端末を失効する':'この端末の接続を停止する',action==='revoke')))}`,csrf,nonce,'',{env,active:'devices',updatedAt:jst(now)});
      }
      if(path==='/enrollments') {
        const rows=await repo.rows(s.tenant,"SELECT enrollment_id,alias,state,fingerprint,device_id FROM enrollments WHERE tenant_id=? AND state IN ('issued','claimed','admin_approved') ORDER BY issued_at DESC LIMIT 20");
        return page('端末登録',`${note('登録の手順',`<ol><li>登録コードを発行し、Macの mcs connect へ入力します。</li><li>Macがclaimするとfingerprintが記録されます。</li><li>環境・別名・送信範囲・fingerprintをMacの表示と照合して承認します。拒否は紐付く端末の登録と全credentialを失効します。</li></ol>`)}<h2>登録コードの発行</h2>${form('/admin/v1/enrollments','<label>管理用の別名（患者情報を含めない） <input name="alias" maxlength="40" required autocomplete="off"></label>','登録コードを発行する')}<h2>承認待ち</h2>${rows.map(row=>`<article><h3>${escapeHTML(row.alias)} ${pill('warning',label(row.state))}</h3><p class="meta">登録ID <code>${escapeHTML(row.enrollment_id)}</code>${row.device_id?` · 端末 <code>${escapeHTML(row.device_id)}</code>`:''}</p>${row.fingerprint?`<p>Macの表示と照合するfingerprint <code>${escapeHTML(row.fingerprint.slice(0,16))}</code></p>${actions([form('/admin/v1/enrollments/approve',hidden('enrollment_id',row.enrollment_id)+'<label>Macのfingerprintを入力 <input name="fingerprint" pattern="[0-9a-f]{16}" minlength="16" maxlength="16" required autocomplete="off"></label>','一致を確認して管理者承認する'),form('/admin/v1/enrollments/reject',hidden('enrollment_id',row.enrollment_id),'この登録を拒否する',true)])}`:'<p class="meta">Macからのclaimを待っています。</p>'}</article>`).join('')||'<p class="empty">承認待ちはありません。</p>'}`,csrf,nonce,'',{env,active:'enrollments',updatedAt:jst(now)});
      }
      if(path==='/access')return page('全顧客の閲覧権限',healthGrantContent(await healthGrantView(env,s,repo,identity,now),now),csrf,nonce,'',{env,active:'access',updatedAt:jst(now)});
      if(path==='/auto')return await autoOpsPage(env,s,repo,identity,now,csrf,nonce);
      if(path==='/rollouts')return await rolloutPage(env,s,repo,identity,null,now,csrf,nonce);
      if(/^\/rollouts\/[0-9a-f-]{36}$/.test(path))return await rolloutPage(env,s,repo,identity,path.slice(10),now,csrf,nonce);
      if(path==='/audit') {
        const rows=await repo.rows(s.tenant,'SELECT action,resource_id,result,created_at FROM audit_events WHERE tenant_id=? ORDER BY created_at DESC LIMIT 100');
        return page('監査',`${heatmapPanel(await auditHeatmapRows(repo,s.tenant,now))}${auditTable(rows,'監査（最新100件）')}`,csrf,nonce,'',{env,active:'audit',updatedAt:jst(now)});
      }
      throw new HttpError(400,'UNKNOWN_ROUTE');
    } catch(e){
      await reportPlatformFailure(observer,'console',e,env,clock());
      return response(e instanceof HttpError?e.status:503,{code:e instanceof HttpError?e.code:'STORAGE_UNAVAILABLE'},id);
    }
  }};
}
export default createConsole(undefined,undefined,{observer:createPlatformLogObserver()});
