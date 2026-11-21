// Pure presentation for the server-rendered Console: strings in, HTML strings out. No DB, env or network access.
// CSP allows only the nonce'd <style>/<script>, so nothing here emits style="" attributes, <img>, data: URIs or remote assets.

export const escapeHTML=v=>String(v??'未取得').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;');
const attr=v=>escapeHTML(v);
const num=v=>Number.isFinite(v)?v:0;

/** Status tones are reserved meaning, always shown with an icon and a label (validated with the dataviz palette script). */
export const TONES=Object.freeze({
  good:{icon:'●',label:'正常'},warning:{icon:'▲',label:'注意'},critical:{icon:'■',label:'要対応'},neutral:{icon:'○',label:'不明'},info:{icon:'◆',label:'情報'},
});
const tone=t=>Object.hasOwn(TONES,t)?t:'neutral';

export const STYLES=`:root{--ink:#15283b;--ink-2:#3d5368;--ink-3:#5b6f82;--bg:#f3f6f8;--surface:#ffffff;--line:#d2dce5;--line-2:#e6ecf1;--brand:#124c76;--brand-ink:#ffffff;--focus:#b87500;
--good:#1f6fbf;--warning:#d69a00;--critical:#c0392b;--neutral:#8a96a3;--good-bg:#e9f2fb;--warning-bg:#fff4dc;--critical-bg:#fbeceb;--neutral-bg:#eef1f4;--info-bg:#eef3f8;
font:16px/1.6 system-ui,-apple-system,"Hiragino Sans","Noto Sans JP",sans-serif;color:var(--ink);background:var(--bg)}
*{box-sizing:border-box}body{margin:0;background:var(--bg)}a{color:#084e8a}a:hover{color:#063a66}
.skip{position:absolute;left:-999px}.skip:focus{left:1rem;top:1rem;background:var(--surface);padding:.5rem 1rem;z-index:2}
.app{display:grid;grid-template-columns:1fr;min-height:100vh}
.side{background:#0f2b42;color:#e4edf4;padding:1rem}.side a{color:#e4edf4;text-decoration:none}.brand{display:block;font-weight:700;font-size:1.05rem;margin-bottom:.25rem}
.scope{display:block;font-size:.85rem;color:#b9cddd;margin-bottom:1rem}
.nav-group{margin:0 0 1rem}.nav-group h2{font-size:.78rem;letter-spacing:.04em;color:#9fb6c9;margin:.5rem 0;font-weight:600}
.nav-group ul{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;gap:.25rem}
.nav-group a{display:block;padding:.5rem .75rem;border-radius:.375rem;min-height:44px;line-height:1.75}
.nav-group a:hover{background:#1b4262}.nav-group a[aria-current="page"]{background:#e4edf4;color:#0f2b42;font-weight:700}
main{padding:clamp(1rem,3vw,2rem);min-width:0}
.page-head{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:.5rem 1rem;margin-bottom:1rem}
h1{font-size:1.6rem;margin:0}h2{font-size:1.2rem;margin:1.5rem 0 .75rem}h3{font-size:1.05rem}
.meta{color:var(--ink-3);font-size:.9rem;margin:0}
.panel{background:var(--surface);border:1px solid var(--line);border-radius:.5rem;padding:clamp(1rem,2.5vw,1.5rem);margin:0 0 1rem}
.panel>h2:first-child{margin-top:0}
.grid{display:grid;gap:1rem;grid-template-columns:repeat(auto-fit,minmax(min(14rem,100%),1fr));margin:0 0 1rem}.grid-2{display:grid;gap:1rem;grid-template-columns:repeat(auto-fit,minmax(min(20rem,100%),1fr))}
.kpi{background:var(--surface);border:1px solid var(--line);border-left:4px solid var(--line);border-radius:.5rem;padding:1rem}
.kpi.tone-good{border-left-color:var(--good)}.kpi.tone-warning{border-left-color:var(--warning)}.kpi.tone-critical{border-left-color:var(--critical)}.kpi.tone-neutral{border-left-color:var(--neutral)}.kpi.tone-info{border-left-color:var(--brand)}
.kpi-label{margin:0;color:var(--ink-2);font-size:.9rem}.kpi-value{margin:.25rem 0;font-size:2rem;font-weight:700;line-height:1.2;font-variant-numeric:tabular-nums}
.kpi-value small{font-size:.95rem;font-weight:500;color:var(--ink-3);margin-left:.25rem}.kpi-hint{margin:0;font-size:.85rem;color:var(--ink-3)}
.pill{display:inline-flex;align-items:center;gap:.35rem;padding:.1rem .6rem;border-radius:999px;font-size:.88rem;border:1px solid transparent;white-space:nowrap}
.pill.tone-good{background:var(--good-bg);color:#154f8c;border-color:#b9d3ef}.pill.tone-warning{background:var(--warning-bg);color:#6b4b00;border-color:#efd08a}
.pill.tone-critical{background:var(--critical-bg);color:#8e2a20;border-color:#efc1bb}.pill.tone-neutral{background:var(--neutral-bg);color:#46525e;border-color:#d3dae1}.pill.tone-info{background:var(--info-bg);color:#284b6b;border-color:#cbd9e6}
table{border-collapse:collapse;width:100%;background:var(--surface)}caption{text-align:left;font-weight:600;padding:0 0 .5rem}
th,td{text-align:left;border-bottom:1px solid var(--line);padding:.65rem .7rem;overflow-wrap:anywhere;vertical-align:top}
thead th{background:#f7f9fb;font-size:.88rem;color:var(--ink-2);position:sticky;top:0}tbody tr:hover{background:#f7fafc}td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
.scroll{overflow-x:auto}.scroll:focus-visible{outline:3px solid var(--focus);outline-offset:3px}.web-observations{min-width:60rem}.device-table{min-width:64rem}.grid.kpis{grid-template-columns:repeat(auto-fill,minmax(min(10rem,100%),1fr))}
.empty{color:var(--ink-3);padding:1rem;border:1px dashed var(--line);border-radius:.5rem;background:#fafbfc;margin:0}
dl.facts{display:grid;grid-template-columns:minmax(min(10rem,40%),auto) 1fr;gap:.25rem 1rem;margin:0}dl.facts dt{font-weight:600;color:var(--ink-2)}dl.facts dd{margin:0;overflow-wrap:anywhere}dl.facts dd .nowrap{white-space:nowrap;overflow-wrap:normal}
dt{font-weight:bold;margin-top:.6rem}dd{margin:0 0 .5rem;overflow-wrap:anywhere}
.attention{list-style:none;margin:0;padding:0}.attention li{display:flex;flex-wrap:wrap;gap:.5rem 1rem;align-items:center;justify-content:space-between;padding:.6rem 0;border-bottom:1px solid var(--line-2)}
.attention li:last-child{border-bottom:0}
.chart{margin:0}.chart figcaption{font-weight:600;margin-bottom:.5rem}.chart svg{display:block;width:100%;max-width:100%;height:auto;overflow:visible}
.chart .axis{stroke:var(--line);stroke-width:1}.chart .grid-line{stroke:var(--line-2);stroke-width:1}.chart text{fill:var(--ink-3);font-size:12px}
.mark-good{fill:var(--good)}.mark-warning{fill:var(--warning)}.mark-critical{fill:var(--critical)}.mark-neutral{fill:url(#sdc-hatch)}.mark-brand,.mark-info{fill:var(--brand)}.track{fill:var(--line-2)}
.chart .mark:hover,.chart .mark:focus{opacity:.82}.hatch-bg{fill:#e4e8ec}.hatch-line{stroke:#7d8996;stroke-width:2}
.legend{list-style:none;margin:.5rem 0 0;padding:0;display:flex;flex-wrap:wrap;gap:.25rem 1rem;font-size:.9rem}.legend li{display:flex;align-items:center;gap:.4rem}
.swatch{width:.8rem;height:.8rem;border-radius:2px;display:inline-block}.swatch.tone-good{background:var(--good)}.swatch.tone-warning{background:var(--warning)}.swatch.tone-critical{background:var(--critical)}
.swatch.tone-neutral{background:repeating-linear-gradient(45deg,#e4e8ec 0 2px,#7d8996 2px 4px)}.swatch.brand,.swatch.tone-info{background:var(--brand)}
.meter-row svg{display:block;width:100%}
.axis-labels{display:flex;flex-wrap:wrap;justify-content:space-between;gap:.25rem 1rem;margin:.25rem 0 0;font-size:.85rem;color:var(--ink-3);font-variant-numeric:tabular-nums}
details.data{margin-top:.5rem;font-size:.9rem}details.data summary{cursor:pointer;color:#084e8a;min-height:44px;display:flex;align-items:center}
.meter-row{margin:.75rem 0}.meter-row .meter-head{display:flex;flex-wrap:wrap;justify-content:space-between;gap:.25rem 1rem;font-size:.92rem}
.flag-list{list-style:none;margin:0;padding:0;display:grid;gap:.5rem;grid-template-columns:repeat(auto-fit,minmax(min(15rem,100%),1fr))}
.flag-list li{display:flex;justify-content:space-between;align-items:center;gap:.75rem;border:1px solid var(--line-2);border-radius:.375rem;padding:.55rem .75rem}
label{display:block;margin:1rem 0}input,select,textarea{font:inherit;padding:.5rem;max-width:100%;border:1px solid #9fb0c0;border-radius:.25rem;background:var(--surface);color:var(--ink)}
button{font:inherit;min-height:44px;padding:.5rem 1rem;background:var(--brand);color:var(--brand-ink);border:0;border-radius:.25rem;cursor:pointer}
button:hover{background:#0d3a5c}button:disabled{opacity:.6;cursor:progress}
button.danger{background:var(--critical)}button.danger:hover{background:#96271d}
a:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible,button:focus-visible,summary:focus-visible,.mark:focus-visible{outline:3px solid var(--focus);outline-offset:3px}
pre{white-space:pre-wrap;overflow-wrap:anywhere}.provision-bundle{width:100%}code{overflow-wrap:anywhere}
.warning{border-left:4px solid #a45400;padding:.75rem;background:#fff7e8}
#result{white-space:pre-wrap;overflow-wrap:anywhere;min-height:2rem;margin:1rem 0 0}#result:not(:empty){padding:.75rem 1rem;border:1px solid var(--line);border-radius:.375rem;background:var(--surface)}
form{padding:1rem 0;border-top:1px solid var(--line-2)}
article{border-top:1px solid var(--line-2);padding-top:.5rem}
.device-cards{display:grid;gap:1rem;grid-template-columns:repeat(auto-fill,minmax(min(17rem,100%),1fr))}
.device-card{background:var(--surface);border:1px solid var(--line);border-radius:.5rem;padding:1rem;min-width:0}
.device-card h3{margin:0;font-size:1.05rem;overflow-wrap:anywhere}
.card-pills{display:flex;flex-wrap:wrap;gap:.35rem;margin:.4rem 0 .6rem}
.card-pills .pill{white-space:normal;text-align:left}
@media (min-width:64rem){.app{grid-template-columns:15.5rem 1fr}.side{position:sticky;top:0;height:100vh;overflow-y:auto}.nav-group ul{display:block}}
@media (prefers-reduced-motion:no-preference){
.grow-x{transform-box:fill-box;transform-origin:left center;animation:sdc-grow-x .6s cubic-bezier(.2,.7,.2,1) both}
.grow-y{transform-box:fill-box;transform-origin:center bottom;animation:sdc-grow-y .5s cubic-bezier(.2,.7,.2,1) both}
.fade-in{animation:sdc-fade .35s ease-out both}
@keyframes sdc-grow-x{from{transform:scaleX(0)}to{transform:scaleX(1)}}@keyframes sdc-grow-y{from{transform:scaleY(0)}to{transform:scaleY(1)}}
@keyframes sdc-fade{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:none}}}
@media (forced-colors:active){.chart .mark,.track{stroke:CanvasText;stroke-width:1}.pill,.kpi,.panel{border:1px solid CanvasText}.swatch{border:1px solid CanvasText}}
@media print{.side{display:none}.app{display:block}}`;

const NAV=[
  ['状態監視',[['/','概要','overview'],['/devices','端末一覧','devices']]],
  ['登録と配布',[['/enrollments','端末登録','enrollments'],['/provisioning','初回設定の配布','provisioning','provision'],['/rollouts','段階配信','rollouts','rollout']]],
  ['支援',[['/support','サポート案件','support','support'],['/web/observations','Web認証・権限の観測','web','web']]],
  ['記録',[['/audit','監査','audit']]],
];
/** Grouped navigation; optional entries appear only when their feature flag is on. Existing hrefs are unchanged. */
export function navigation(prefix='',active='',flags={}) {
  return `<nav aria-label="主ナビゲーション">${NAV.map(([group,items])=>{
    const shown=items.filter(([, , , flag])=>!flag||flags[flag]);
    return shown.length?`<section class="nav-group"><h2>${escapeHTML(group)}</h2><ul>${shown.map(([href,text,key])=>`<li><a href="${attr(prefix+href)}"${key===active?' aria-current="page"':''}>${escapeHTML(text)}</a></li>`).join('')}</ul></section>`:'';
  }).join('')}</nav>`;
}

/** Full document body; the caller keeps its Response headers (CSP/no-store) and supplies its existing form script unchanged. */
export function shell({title,content,csrf,nonce,prefix='',active='',flags={},script='',updatedAt=''}) {
  const scope=prefix?'許可された接続先の状態監視':'自社Mac 1台の接続監視';
  return `<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="csrf" content="${attr(csrf)}"><title>${escapeHTML(title)} | CSDC</title>
<style nonce="${attr(nonce)}">${STYLES}</style>
<a class="skip" href="#main">本文へ移動</a><div class="app"><header class="side"><strong class="brand">CSDC · ${escapeHTML(scope)}</strong><span class="scope">${prefix?'顧客スコープ':'自社スコープ'}</span>${navigation(prefix,active,flags)}</header>
<main id="main"><div class="page-head"><h1>${escapeHTML(title)}</h1>${updatedAt?`<p class="meta">最終更新（JST）: ${escapeHTML(updatedAt)}</p>`:''}</div>${content}<p id="result" role="status" aria-live="polite"></p><noscript><p class="warning">この画面のフォーム操作にはJavaScriptが必要です。閲覧はできますが、保存・承認・発行は実行できません。</p></noscript></main></div>${hatchDefs()}<script nonce="${attr(nonce)}">${script}</script></html>`;
}

// One shared pattern so "unknown/never seen" is never conveyed by gray alone.
function hatchDefs() {
  return '<svg width="0" height="0" aria-hidden="true" focusable="false" class="defs"><defs><pattern id="sdc-hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect class="hatch-bg" width="6" height="6"></rect><line class="hatch-line" x1="0" y1="0" x2="0" y2="6"></line></pattern></defs></svg>';
}

export function pill(kind,text) {const t=tone(kind);return `<span class="pill tone-${t}"><span aria-hidden="true">${TONES[t].icon}</span>${escapeHTML(text??TONES[t].label)}</span>`;}
export function panel(title,content,{id='',description=''}={}) {
  return `<section class="panel fade-in"${id?` id="${attr(id)}" aria-labelledby="${attr(id)}-h"`:''}><h2${id?` id="${attr(id)}-h"`:''}>${escapeHTML(title)}</h2>${description?`<p class="meta">${escapeHTML(description)}</p>`:''}${content}</section>`;
}
export function kpi({label,value,unit='',hint='',tone:t='neutral',href=''}) {
  const v=`<p class="kpi-value">${escapeHTML(value)}${unit?`<small>${escapeHTML(unit)}</small>`:''}</p>`;
  return `<div class="kpi tone-${tone(t)}"><p class="kpi-label">${escapeHTML(label)}</p>${href?`<a href="${attr(href)}">${v}</a>`:v}${hint?`<p class="kpi-hint">${escapeHTML(hint)}</p>`:''}</div>`;
}
export const kpiRow=items=>`<div class="grid kpis">${items.map(kpi).join('')}</div>`;

/** Accessible table: caption, scoped headers, a focusable scroll region and a mandatory empty message. Cells are escaped unless given as {html}. */
export function table({caption,columns,rows,empty,label=caption,className=''}) {
  if(!rows.length)return `<p class="empty">${escapeHTML(empty)}</p>`;
  const cell=(v,c)=>{const html=v&&typeof v==='object'&&'html'in v?v.html:escapeHTML(v);return `<td${c.num?' class="num"':''}>${html}</td>`;};
  return `<div class="scroll" role="region" aria-label="${attr(label)}" tabindex="0"><table${className?` class="${attr(className)}"`:''}><caption>${escapeHTML(caption)}</caption><thead><tr>${columns.map(c=>`<th scope="col"${c.num?' class="num"':''}>${escapeHTML(c.label)}</th>`).join('')}</tr></thead><tbody>${rows.map(r=>`<tr>${columns.map((c,i)=>cell(r[i],c)).join('')}</tr>`).join('')}</tbody></table></div>`;
}
const dataTable=(caption,head,rows)=>`<details class="data"><summary>数値を表で見る</summary>${table({caption,columns:head.map((label,i)=>({label,num:i>0})),rows,empty:'データはありません。'})}</details>`;
let figureSeq=0;
const figureId=key=>`fig-${key}-${++figureSeq}`;

/** Part-to-whole status bar (e.g. device freshness). Legend with counts is always shown; segments keep 2px gaps. */
export function statusBar({key,title,segments,unit='台',empty}) {
  const total=segments.reduce((n,s)=>n+num(s.value),0),id=figureId(key);
  if(!total)return `<figure class="chart"><figcaption>${escapeHTML(title)}</figcaption><p class="empty">${escapeHTML(empty)}</p></figure>`;
  const width=600,height=28,gap=2,visible=segments.filter(s=>num(s.value)>0);
  const usable=width-gap*(visible.length-1);let x=0;
  const marks=visible.map((s,i)=>{const w=Math.max(4,usable*s.value/total),r=`<g class="mark" tabindex="0" role="img" aria-label="${attr(`${s.label}: ${s.value}${unit}`)}"><title>${escapeHTML(`${s.label}: ${s.value}${unit}（${Math.round(s.value/total*100)}%）`)}</title><rect class="mark-${tone(s.tone)} grow-x" x="${x.toFixed(1)}" y="0" width="${w.toFixed(1)}" height="${height}" rx="4"></rect></g>`;x+=w+gap;return r;}).join('');
  return `<figure class="chart" aria-labelledby="${id}"><figcaption id="${id}">${escapeHTML(title)}（計 ${total}${escapeHTML(unit)}）</figcaption><svg viewBox="0 0 ${width} ${height}" role="group" aria-labelledby="${id}" preserveAspectRatio="none" height="${height}"><title>${escapeHTML(title)}</title>${marks}</svg>
<ul class="legend">${segments.map(s=>`<li><span class="swatch tone-${tone(s.tone)}" aria-hidden="true"></span><span aria-hidden="true">${TONES[tone(s.tone)].icon}</span>${escapeHTML(s.label)} <strong>${num(s.value)}${escapeHTML(unit)}</strong></li>`).join('')}</ul>${dataTable(title,['状態','件数'],segments.map(s=>[s.label,num(s.value)]))}</figure>`;
}

/** Usage against a fixed limit; tone changes at 70% and 90% and the numbers are always printed. */
export function meter({label,used,limit,unit='件',note=''}) {
  const u=num(used),l=num(limit),ratio=l>0?Math.min(1,u/l):0,pct=l>0?Math.round(u/l*100):0,t=l<=0?'neutral':ratio>=.9?'critical':ratio>=.7?'warning':'good';
  const width=600,height=12;
  return `<div class="meter-row"><div class="meter-head"><span>${escapeHTML(label)}</span><span>${pill(t,l>0?`${pct}%`:'上限未設定')} ${u.toLocaleString('ja-JP')} / ${l>0?l.toLocaleString('ja-JP'):'—'} ${escapeHTML(unit)}</span></div>
<svg viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" height="${height}" role="img" aria-label="${attr(`${label}: ${u} / ${l} ${unit}`)}"><title>${escapeHTML(`${label}: ${u} / ${l} ${unit}`)}</title><rect class="track" x="0" y="0" width="${width}" height="${height}" rx="4"></rect>${u>0&&l>0?`<rect class="mark mark-${t==='good'?'brand':t} grow-x" x="0" y="0" width="${Math.max(4,width*ratio).toFixed(1)}" height="${height}" rx="4"></rect>`:''}</svg>${note?`<p class="kpi-hint">${escapeHTML(note)}</p>`:''}</div>`;
}

/** Single-series daily columns with one y axis, a baseline, max label and first/last dates; each column has a native tooltip. */
export function activityChart({key,title,points,unit='件',axisNote='UTC日'}) {
  const id=figureId(key),max=Math.max(0,...points.map(p=>num(p.count)));
  if(!points.length)return `<figure class="chart"><figcaption>${escapeHTML(title)}</figcaption><p class="empty">記録はありません。</p></figure>`;
  const width=600,height=140,top=4,bottom=4,left=8,plot=height-top-bottom,step=(width-left*2)/points.length,bar=Math.max(4,step-4);
  const cols=points.map((p,i)=>{const v=num(p.count),h=max?Math.max(v?3:0,plot*v/max):0,x=left+i*step+(step-bar)/2;
    return `<g class="mark" role="img" aria-label="${attr(`${p.bucket}: ${v}${unit}`)}"><title>${escapeHTML(`${p.bucket}: ${v}${unit}`)}</title><rect class="track" x="${x.toFixed(1)}" y="${top}" width="${bar.toFixed(1)}" height="${plot}" rx="3" opacity=".35"></rect>${h?`<rect class="mark-brand grow-y" x="${x.toFixed(1)}" y="${(top+plot-h).toFixed(1)}" width="${bar.toFixed(1)}" height="${h.toFixed(1)}" rx="3"></rect>`:''}</g>`;}).join('');
  return `<figure class="chart" aria-labelledby="${id}"><figcaption id="${id}">${escapeHTML(title)}</figcaption><svg viewBox="0 0 ${width} ${height}" role="group" aria-labelledby="${id}"><title>${escapeHTML(title)}</title>
<line class="grid-line" x1="0" y1="${top}" x2="${width}" y2="${top}"></line>${cols}<line class="axis" x1="0" y1="${top+plot}" x2="${width}" y2="${top+plot}"></line></svg>
<p class="axis-labels"><span>${escapeHTML(points[0].bucket)}</span><span>最大 ${max}${escapeHTML(unit)}</span><span>${escapeHTML(points.at(-1).bucket)}（${escapeHTML(axisNote)}）</span></p>
${dataTable(title,['日付','件数'],points.map(p=>[p.bucket,num(p.count)]))}</figure>`;
}

/** Counts by named state (cases, transfers, diagnostics) as labeled horizontal bars sharing one scale. */
export function stateBars({key,title,items,unit='件',empty}) {
  const id=figureId(key),max=Math.max(0,...items.map(i=>num(i.value)));
  if(!items.length||!max)return `<figure class="chart"><figcaption>${escapeHTML(title)}</figcaption><p class="empty">${escapeHTML(empty)}</p></figure>`;
  const row=26,width=600,labelW=0,height=items.length*row;
  const bars=items.map((it,i)=>{const w=Math.max(it.value?4:0,(width-labelW)*num(it.value)/max);return `<g class="mark" role="img" aria-label="${attr(`${it.label}: ${num(it.value)}${unit}`)}"><title>${escapeHTML(`${it.label}: ${num(it.value)}${unit}`)}</title><rect class="track" x="0" y="${i*row+4}" width="${width}" height="16" rx="4" opacity=".35"></rect>${w?`<rect class="mark-${it.tone?tone(it.tone):'brand'} grow-x" x="0" y="${i*row+4}" width="${w.toFixed(1)}" height="16" rx="4"></rect>`:''}</g>`;}).join('');
  return `<figure class="chart" aria-labelledby="${id}"><figcaption id="${id}">${escapeHTML(title)}</figcaption><div class="grid-2"><svg viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" height="${height}" role="group" aria-labelledby="${id}"><title>${escapeHTML(title)}</title>${bars}</svg>
<ul class="legend">${items.map(it=>`<li>${it.tone?pill(it.tone,it.label):`<span class="swatch brand" aria-hidden="true"></span>${escapeHTML(it.label)}`} <span>${num(it.value)}${escapeHTML(unit)}</span></li>`).join('')}</ul></div>${dataTable(title,['状態','件数'],items.map(it=>[it.label,num(it.value)]))}</figure>`;
}

/** Items needing a person, each with its reason and a link to the safe next step. */
export function attentionList(items,empty='対応が必要な項目はありません。') {
  return items.length?`<ul class="attention">${items.map(i=>`<li><span>${pill(i.tone,i.status)} <strong>${escapeHTML(i.title)}</strong> <span class="meta">${escapeHTML(i.detail??'')}</span></span>${i.href?`<a href="${attr(i.href)}">${escapeHTML(i.action??'確認する')}</a>`:''}</li>`).join('')}</ul>`:`<p class="empty">${escapeHTML(empty)}</p>`;
}

/** Which optional capabilities are switched on; OFF is the safe default and is labeled, not hidden. */
export function featureFlags(items) {
  return `<ul class="flag-list">${items.map(f=>`<li><span>${escapeHTML(f.label)}</span>${f.on?pill('good','有効'):pill('neutral','無効')}</li>`).join('')}</ul>`;
}
export const facts=pairs=>`<dl class="facts">${pairs.map(([k,v])=>`<dt>${escapeHTML(k)}</dt><dd>${v&&typeof v==='object'&&'html'in v?v.html:escapeHTML(v)}</dd>`).join('')}</dl>`;

/** Responsive card list: replaces wide tables so nothing needs horizontal scrolling and no value is clipped. */
export function deviceCards(items) {
  if(!items.length)return '<p class="empty">閲覧できる端末はありません。</p>';
  return `<div class="device-cards">${items.map(d=>`<article class="device-card"><h3><a href="${attr(d.href)}">${escapeHTML(d.alias)}</a></h3><p class="card-pills">${(d.pills??[]).map(([t,txt])=>pill(t,txt)).join('')}</p>${d.facts?.length?facts(d.facts):''}</article>`).join('')}</div>`;
}
