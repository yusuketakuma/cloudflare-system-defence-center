import { ONLINE_MS } from './history.js';
import { escapeHTML } from './console-ui.js';

// Console各画面で共有する値の整形と、端末行の表示値。DB・env・画面の組み立ては持たない。
export function freshness(contact,now) { return contact===null?'never_seen':now-contact<=ONLINE_MS?'online':now-contact<=86400000?'stale':'offline'; }
export const jst=ms=>typeof ms!=='number'?'未取得':new Date(ms).toLocaleString('ja-JP',{timeZone:'Asia/Tokyo',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false})+' JST';
export const LABELS={online:'オンライン',stale:'遅延',offline:'オフライン',never_seen:'未接続',unknown:'不明',pending:'承認待ち',active:'有効',suspended:'停止',revoked:'失効',running:'稼働中',stopped:'停止中',ok:'正常',skewed:'ずれあり',future:'未来時刻',old:'古い観測',clock_untrusted:'時計未確認',out_of_order:'順序逆転',issued:'コード発行済み',claimed:'Mac登録済み・承認待ち',admin_approved:'管理者承認済み・Mac同意待ち'};
export const label=v=>v==null?'未取得':LABELS[v]??String(v);
// 経過を先に読ませ、絶対時刻(JST)はtitleと後置に残す。未来の時刻(期限など)には使わない。
export const ago=(ms,now)=>{if(typeof ms!=='number')return '未取得';const d=now-ms;return d<0?jst(ms):d<60000?'1分以内':d<3600000?`${Math.floor(d/60000)}分前`:d<86400000?`${Math.floor(d/3600000)}時間前`:`${Math.floor(d/86400000)}日前`;};
export const when=(ms,now)=>typeof ms!=='number'||ms>now?jst(ms):{html:`<time datetime="${new Date(ms).toISOString()}" title="${escapeHTML(jst(ms))}">${ago(ms,now)}</time> <span class="meta">${escapeHTML(jst(ms).slice(5,16))}</span>`};
export const whenCell=(ms,now)=>{const w=when(ms,now);return typeof w==='string'?{text:w,sort:ms??0}:{...w,sort:ms};};
export const remaining=(ms,now)=>{const d=ms-now;return d<3600000?`残り${Math.max(1,Math.floor(d/60000))}分`:d<86400000?`残り${Math.floor(d/3600000)}時間`:`残り${Math.floor(d/86400000)}日`;};
export const short=v=>typeof v==='string'&&/^[0-9a-f]{40}$/.test(v)?v.slice(0,12):v;
export function deviceView(row,now) {
  let snapshot=null;try{snapshot=row.snapshot?JSON.parse(row.snapshot):null;}catch{}
  return {device_id:row.device_id,alias:row.alias,registration:row.state,communication:freshness(row.last_contact_at,now),last_contact_at:row.last_contact_at,
    last_observed_at:row.last_observed_at,last_reported_at:row.last_reported_at??null,observation:row.observation_status&&row.observation_status!=='normal'?row.observation_status:row.last_observed_at===null?'unknown':freshness(row.last_observed_at,now),
    process:snapshot?.runtime?.mcs_process??'unknown',runtime_mode:snapshot?.runtime?.mode??'unknown',clock_status:row.last_clock_status??'unknown',
    installed_commit:snapshot?.installed?.mcs_commit??null,loaded_commit:snapshot?.runtime?.loaded_commit??null,
    python_version:snapshot?.installed?.python_version??null,macos_version:snapshot?.installed?.macos_version??null,connector_version:snapshot?.connector_version??null,
    sequence:row.highest_sequence??0,dropped_events:snapshot?.dropped_events??null,created_at:row.created_at??null};
}
// Reserved status tones for table pills; anything unlisted (unknown, never_seen) stays neutral rather than looking healthy.
export const STATUS_TONES={registration:{active:'good',pending:'warning',suspended:'critical',revoked:'critical'},communication:{online:'good',stale:'warning',offline:'critical'},process:{running:'good',stopped:'critical'},clock_status:{ok:'good',skewed:'warning'}};
export const hidden=(name,value)=>`<input type="hidden" name="${name}" value="${escapeHTML(value)}">`;
export const codeCell=v=>({html:`<code>${escapeHTML(v)}</code>`});
export const fmtBytes=n=>{if(!Number.isFinite(n))return n;const units=['bytes','KiB','MiB','GiB','TiB'];let v=n,i=0;while(v>=1024&&i<units.length-1){v/=1024;i++;}return i?`${v.toFixed(1)} ${units[i]}`:`${n} bytes`;};
export const fmtSeconds=n=>{if(!Number.isFinite(n))return n;const d=Math.floor(n/86400),h=Math.floor(n%86400/3600),m=Math.floor(n%3600/60);return d?`${d}日 ${h}時間`:h?`${h}時間 ${m}分`:m?`${m}分 ${Math.floor(n%60)}秒`:`${n}秒`;};
