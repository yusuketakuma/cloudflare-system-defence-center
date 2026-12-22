// Pure presentation for the server-rendered Console: strings in, HTML strings out. No DB, env or network access.
// CSP allows only the nonce'd <style>/<script>, so nothing here emits style="" attributes, <img>, data: URIs or remote assets.
// Design notes, research basis and the phased plan: docs/design/console-ux.md.

export const escapeHTML=v=>String(v??'未取得').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;');
const attr=v=>escapeHTML(v);
const num=v=>Number.isFinite(v)?v:0;

/** Status tones are reserved meaning, always shown with an icon and a label (validated with the dataviz palette script, light and dark). */
export const TONES=Object.freeze({
  good:{icon:'●',label:'正常'},warning:{icon:'▲',label:'注意'},critical:{icon:'■',label:'要対応'},neutral:{icon:'○',label:'不明'},info:{icon:'◆',label:'情報'},
});
const tone=t=>Object.hasOwn(TONES,t)?t:'neutral';
// Line icons as inline SVG (the CSP forbids <img> and data: URIs). Decorative: the text beside them carries the meaning.
const ICONS={
  overview:'<rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/>',
  devices:'<rect x="4" y="5" width="16" height="11" rx="1.5"/><path d="M2 20h20"/>',
  enroll:'<circle cx="12" cy="12" r="9"/><path d="M12 8v8M8 12h8"/>',
  provision:'<path d="M3 8l9-5 9 5v8l-9 5-9-5z"/><path d="M3 8l9 5 9-5M12 13v8"/>',
  rollout:'<path d="M12 3l9 5-9 5-9-5z"/><path d="M3 12l9 5 9-5M3 16l9 5 9-5"/>',
  support:'<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="3.5"/><path d="M5.6 5.6l3.9 3.9M14.5 14.5l3.9 3.9M18.4 5.6l-3.9 3.9M9.5 14.5l-3.9 3.9"/>',
  web:'<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.2 3 14.8 0 18M12 3c-3 3.2-3 14.8 0 18"/>',
  audit:'<rect x="5" y="4" width="14" height="17" rx="1.5"/><path d="M9 4V2.8h6V4M8.5 10h7M8.5 14h7M8.5 18h4"/>',
  tenants:'<path d="M4 21V5l8-2v18M12 9l8 2v10M2 21h20M7.5 8.5h1M7.5 12.5h1M7.5 16.5h1M15.5 14h1M15.5 17.5h1"/>',
  search:'<circle cx="11" cy="11" r="7"/><path d="M20 20l-4-4"/>',
  expand:'<path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/>',
  theme:'<circle cx="12" cy="12" r="9"/><path d="M12 3a9 9 0 0 1 0 18z" fill="currentColor"/>',
  menu:'<path d="M4 6h16M4 12h16M4 18h16"/>',
  clock:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  info:'<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.5"/>',
  alert:'<path d="M12 3l10 18H2z"/><path d="M12 10v5M12 18v.5"/>',
  check:'<circle cx="12" cy="12" r="9"/><path d="M8 12.5l3 3 5-6"/>',
  pulse:'<path d="M2 12h4l3-8 4 16 3-8h6"/>',
  signal:'<path d="M5 20v-4M10 20v-8M15 20V8M20 20V4"/>',
  cpu:'<rect x="6" y="6" width="12" height="12" rx="1.5"/><rect x="10" y="10" width="4" height="4"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
  disk:'<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
  bell:'<path d="M6 17v-6a6 6 0 0 1 12 0v6l2 2H4zM10 21h4"/>',
  shield:'<path d="M12 3l8 3v6c0 4.5-3.2 7.8-8 9-4.8-1.2-8-4.5-8-9V6z"/>',
  queue:'<path d="M8 6h13M8 12h13M8 18h13M3.5 6h.5M3.5 12h.5M3.5 18h.5"/>',
  download:'<path d="M12 3v12M7 11l5 5 5-5M4 21h16"/>',
  stop:'<circle cx="12" cy="12" r="9"/><path d="M9 9h6v6H9z"/>',
  trash:'<path d="M4 7h16M9 7V4h6v3M6 7l1 14h10l1-14M10 11v6M14 11v6"/>',
  chart:'<path d="M4 20V10M10 20V4M16 20v-7M21 20H2"/>',
  tag:'<path d="M3 12V4h8l10 10-8 8z"/><circle cx="7.5" cy="8.5" r="1"/>',
  arrow:'<path d="M5 12h14M13 6l6 6-6 6"/>',
  inbox:'<path d="M3 13l3-8h12l3 8v6H3zM3 13h5l1 3h6l1-3h5"/>',
  flag:'<path d="M5 21V4h12l-2 4 2 4H5"/>',
  file:'<path d="M6 3h9l4 4v14H6zM15 3v4h4M9 12h7M9 16h7"/>',
  refresh:'<path d="M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7"/>',
};
export const icon=name=>Object.hasOwn(ICONS,name)?`<svg class="ico" viewBox="0 0 24 24" aria-hidden="true" focusable="false">${ICONS[name]}</svg>`:'';
const TONE_RANK={critical:3,warning:2,info:1,neutral:1,good:0};

// Every color is a token so the dark theme is a selected palette (not an automatic flip).
// Status steps: light #1f6fbf/#d69a00/#c0392b on #fff, dark #4a9be8/#c49710/#d9434a on #152330 — both pass the CVD/normal-vision/contrast checks.
const DARK=`color-scheme:dark;--ink:#e4ecf3;--ink-2:#b8c7d4;--ink-3:#93a5b5;--bg:#0c1620;--surface:#152330;--surface-2:#1b2c3b;--line:#2c4052;--line-2:#213343;
--brand:#2b6cb0;--brand-ink:#ffffff;--brand-hover:#3a7cc2;--chart:#5aa6ee;--link:#7cb8f2;--link-hover:#a9d0f5;--focus:#f0b429;
--side-bg:#08111a;--side-ink:#dce7f0;--side-muted:#8fa6b9;--side-hover:#16324a;--side-current-bg:#dce7f0;--side-current-ink:#08111a;
--good:#4a9be8;--warning:#c49710;--critical:#d9434a;--neutral:#7b8a98;
--good-bg:#15304a;--good-ink:#a9d0f5;--good-line:#24507a;--warning-bg:#3a2e0c;--warning-ink:#f0d48a;--warning-line:#6b5416;--critical-bg:#3d1a1d;--critical-ink:#f4b4b0;--critical-line:#7a2f33;
--neutral-bg:#222f3b;--neutral-ink:#c3ced8;--neutral-line:#3a4b5b;--info-bg:#1a2a3a;--info-ink:#b9cde0;--info-line:#33485c;
--hatch-bg:#2a3846;--hatch-line:#8796a4;--heat-0:#1d2d3b;--heat-1:#1757ac;--heat-2:#2370cd;--heat-3:#519ced;--heat-4:#b6d5f8;--shadow:0 1px 2px rgba(0,0,0,.4);--overlay:rgba(0,0,0,.6);`;

export const STYLES=`:root{color-scheme:light;--ink:#15283b;--ink-2:#3d5368;--ink-3:#586c7f;--bg:#f2f5f8;--surface:#ffffff;--surface-2:#f7f9fb;--line:#d2dce5;--line-2:#e6ecf1;
--brand:#124c76;--brand-ink:#ffffff;--brand-hover:#0d3a5c;--chart:#124c76;--link:#084e8a;--link-hover:#063a66;--focus:#b87500;
--side-bg:#0f2b42;--side-ink:#e4edf4;--side-muted:#9fb6c9;--side-hover:#1b4262;--side-current-bg:#e4edf4;--side-current-ink:#0f2b42;
--good:#1f6fbf;--warning:#d69a00;--critical:#c0392b;--neutral:#8a96a3;
--good-bg:#e9f2fb;--good-ink:#154f8c;--good-line:#b9d3ef;--warning-bg:#fff4dc;--warning-ink:#6b4b00;--warning-line:#efd08a;--critical-bg:#fbeceb;--critical-ink:#8e2a20;--critical-line:#efc1bb;
--neutral-bg:#eef1f4;--neutral-ink:#46525e;--neutral-line:#d3dae1;--info-bg:#eef3f8;--info-ink:#284a68;--info-line:#cad8e6;
--hatch-bg:#e4e8ec;--hatch-line:#7d8996;--heat-0:#eef3f8;--heat-1:#b6d5f8;--heat-2:#6aabf1;--heat-3:#2370cd;--heat-4:#0e3d7e;--shadow:0 1px 2px rgba(15,43,66,.06);--overlay:rgba(8,17,26,.45);
font:16px/1.6 system-ui,-apple-system,"Hiragino Sans","Noto Sans JP",sans-serif;color:var(--ink);background:var(--bg)}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){${DARK}}}
:root[data-theme="dark"]{${DARK}}
*{box-sizing:border-box}[hidden]{display:none!important}body{margin:0;background:var(--bg);color:var(--ink)}a{color:var(--link)}a:hover{color:var(--link-hover)}
.skip{position:absolute;left:-999px}.skip:focus{left:1rem;top:1rem;background:var(--surface);padding:.5rem 1rem;z-index:5}
.app{display:grid;grid-template-columns:1fr;min-height:100vh}
.side{background:var(--side-bg);color:var(--side-ink);padding:1rem}.side a{color:var(--side-ink);text-decoration:none}.brand{display:flex;align-items:center;gap:.45rem;font-weight:700;font-size:1.05rem;margin-bottom:.25rem;letter-spacing:.01em}
.scope{display:block;font-size:.85rem;color:var(--side-muted);margin-bottom:1rem;overflow-wrap:anywhere}
.nav-group{margin:0 0 1rem}.nav-group h2{font-size:.78rem;letter-spacing:.04em;color:var(--side-muted);margin:.5rem 0;font-weight:600}
.nav-group ul{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;gap:.25rem}
.nav-group a{display:flex;align-items:center;gap:.6rem;padding:.5rem .75rem;border-radius:.375rem;min-height:44px;line-height:1.75}
.nav-group a:hover{background:var(--side-hover)}.nav-group a[aria-current="page"]{background:var(--side-current-bg);color:var(--side-current-ink);font-weight:700}
.content{min-width:0;display:flex;flex-direction:column}
.topbar{position:sticky;top:0;z-index:3;display:flex;align-items:center;justify-content:flex-end;gap:.5rem;padding:.5rem clamp(1rem,3vw,2rem);background:var(--bg);border-bottom:1px solid var(--line-2)}
.topbar .crumb{margin-right:auto;color:var(--ink-3);font-size:.88rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tool{display:inline-flex;align-items:center;gap:.5rem;background:var(--surface);color:var(--ink-2);border:1px solid var(--line);font-size:.9rem;padding:.35rem .75rem}
.tool{white-space:nowrap}.tool:hover{background:var(--surface-2);color:var(--ink)}
kbd{font:inherit;font-size:.78rem;border:1px solid var(--line);border-bottom-width:2px;border-radius:.25rem;padding:0 .35rem;color:var(--ink-3);background:var(--surface-2)}
main{padding:clamp(1rem,3vw,2rem);min-width:0}
.page-head{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:.5rem 1rem;margin-bottom:1rem}
h1{font-size:1.6rem;margin:0;letter-spacing:.01em}h2{font-size:1.2rem;margin:1.5rem 0 .75rem}h3{font-size:1.05rem}
.meta{color:var(--ink-3);font-size:.9rem;margin:0}
.toc{margin:0 0 1rem}.toc ul{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;gap:.35rem}
.toc a{display:inline-flex;align-items:center;min-height:36px;padding:.2rem .75rem;border:1px solid var(--line);border-radius:999px;background:var(--surface);text-decoration:none;font-size:.88rem;color:var(--ink-2)}
.toc a:hover,.toc a[aria-current="true"]{border-color:var(--brand);color:var(--ink)}
.panel{background:var(--surface);border:1px solid var(--line);border-radius:.5rem;padding:clamp(1rem,2.5vw,1.5rem);margin:0 0 1rem;box-shadow:var(--shadow);scroll-margin-top:4.5rem;min-width:0}
.panel{position:relative}.panel>h2:first-child{margin-top:0}.panel>h2:has(+details.hint){padding-right:2.5rem}h2 .ico{margin-right:.45rem;color:var(--ink-3)}
.grid{display:grid;gap:1rem;grid-template-columns:repeat(auto-fit,minmax(min(14rem,100%),1fr));margin:0 0 1rem}.grid-2{display:grid;gap:1rem;grid-template-columns:repeat(auto-fit,minmax(min(20rem,100%),1fr))}
.grid-2>.panel{margin:0 0 1rem}
.banner{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem 1.25rem;border:1px solid var(--line);border-left:6px solid var(--neutral);border-radius:.5rem;background:var(--surface);padding:1rem 1.25rem;margin:0 0 1rem;box-shadow:var(--shadow)}
.banner .banner-icon{font-size:1.4rem;line-height:1}.banner strong{font-size:1.15rem}.banner .banner-text{flex:1 1 16rem;min-width:0}.banner .banner-text p{margin:.15rem 0 0}
.banner.tone-good{border-left-color:var(--good)}.banner.tone-good .banner-icon{color:var(--good)}.banner.tone-warning{border-left-color:var(--warning)}.banner.tone-warning .banner-icon{color:var(--warning)}
.banner.tone-critical{border-left-color:var(--critical)}.banner.tone-critical .banner-icon{color:var(--critical)}.banner.tone-info .banner-icon,.banner.tone-neutral .banner-icon{color:var(--ink-3)}
.stats{display:flex;flex-wrap:wrap;gap:.35rem 1.5rem;margin:.4rem 0 0;padding:0;list-style:none;color:var(--ink-2)}.stats li{display:inline-flex;align-items:center;gap:.4rem}.stats strong{font-variant-numeric:tabular-nums;color:var(--ink)}.stats .ico{color:var(--ink-3)}
.banner .chips{display:flex;flex-wrap:wrap;gap:.35rem;margin:0;padding:0;list-style:none}
.kpi{background:var(--surface);border:1px solid var(--line);border-left:4px solid var(--line);border-radius:.5rem;padding:1rem;box-shadow:var(--shadow);min-width:0}
.kpi.tone-good{border-left-color:var(--good)}.kpi.tone-warning{border-left-color:var(--warning)}.kpi.tone-critical{border-left-color:var(--critical)}.kpi.tone-neutral{border-left-color:var(--neutral)}.kpi.tone-info{border-left-color:var(--brand)}
.kpi>a{text-decoration:none;color:inherit;display:block}.kpi>a:hover .kpi-value{color:var(--link-hover)}
.kpi-label{margin:0;color:var(--ink-2);font-size:.9rem;display:flex;align-items:center;gap:.4rem;overflow-wrap:anywhere}.kpi-label .ico{color:var(--ink-3)}.kpi-value{margin:.25rem 0;font-size:2rem;font-weight:700;line-height:1.2;font-variant-numeric:tabular-nums}
.kpi-value small{font-size:.95rem;font-weight:500;color:var(--ink-3);margin-left:.25rem}.kpi-hint{margin:0;font-size:.85rem;color:var(--ink-3)}
.spark{display:block;width:100%;height:28px;margin:.35rem 0 .15rem;overflow:visible}.spark .spark-line{fill:none;stroke:var(--chart);stroke-width:2;stroke-linejoin:round;stroke-linecap:round;vector-effect:non-scaling-stroke}
.spark .spark-area{fill:var(--chart);opacity:.12}.spark .spark-end{fill:var(--chart)}
.pill{display:inline-flex;align-items:center;gap:.35rem;padding:.1rem .6rem;border-radius:999px;font-size:.88rem;border:1px solid transparent;white-space:nowrap}
.pill.tone-good{background:var(--good-bg);color:var(--good-ink);border-color:var(--good-line)}.pill.tone-warning{background:var(--warning-bg);color:var(--warning-ink);border-color:var(--warning-line)}
.pill.tone-critical{background:var(--critical-bg);color:var(--critical-ink);border-color:var(--critical-line)}.pill.tone-neutral{background:var(--neutral-bg);color:var(--neutral-ink);border-color:var(--neutral-line)}.pill.tone-info{background:var(--info-bg);color:var(--info-ink);border-color:var(--info-line)}
table{border-collapse:collapse;width:100%;background:var(--surface)}caption{text-align:left;font-weight:600;padding:0 0 .5rem}
th,td{text-align:left;border-bottom:1px solid var(--line);padding:.65rem .7rem;overflow-wrap:break-word;vertical-align:top}
thead th{background:var(--surface-2);font-size:.88rem;color:var(--ink-2);position:sticky;top:0}tbody tr:hover{background:var(--surface-2)}td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
th .sort{all:unset;cursor:pointer;display:inline-flex;align-items:center;gap:.3rem;min-height:28px;color:inherit;font-weight:600}th .sort::after{content:"↕";color:var(--ink-3);font-size:.8em}
th[aria-sort="ascending"] .sort::after{content:"↑";color:var(--ink)}th[aria-sort="descending"] .sort::after{content:"↓";color:var(--ink)}th .sort:focus-visible{outline:3px solid var(--focus);outline-offset:2px}
.scroll{overflow-x:auto}.scroll:focus-visible{outline:3px solid var(--focus);outline-offset:3px}.web-observations{min-width:60rem}.device-table{min-width:64rem}.grid.kpis{grid-template-columns:repeat(auto-fill,minmax(min(11rem,100%),1fr))}
.empty{color:var(--ink-3);padding:1rem;border:1px dashed var(--line);border-radius:.5rem;background:var(--surface-2);margin:0}
dl.facts{margin:0}dl.facts dt{font-weight:600;color:var(--ink-2)}dl.facts dd{margin:0;overflow-wrap:anywhere}dl.facts dd .nowrap{white-space:nowrap}
dl{display:grid;grid-template-columns:fit-content(12rem) minmax(0,1fr);gap:.35rem 1.25rem;margin:.5rem 0 1rem}dd .pill{white-space:normal}dt{grid-column:1;font-weight:600;color:var(--ink-2)}dd{grid-column:2;margin:0;overflow-wrap:anywhere}
main>p{max-width:80ch}
.entity{display:flex;flex-wrap:wrap;align-items:center;gap:.75rem 1rem;margin:0 0 .75rem}.entity>div{min-width:0}.entity .meta{overflow-wrap:anywhere}.entity .vital{width:56px;height:56px}.entity-title{font-size:1.3rem;font-weight:700;margin:0;overflow-wrap:anywhere}.entity .card-pills{margin:.25rem 0 0}.entity .meta code{font-size:.85rem}
.tabs{margin:0 0 1rem;border-bottom:1px solid var(--line)}.tabs ul{list-style:none;display:flex;flex-wrap:wrap;gap:.25rem;margin:0;padding:0}
.tabs a{display:block;padding:.6rem 1rem;min-height:44px;text-decoration:none;color:var(--ink-2);border-bottom:3px solid transparent;margin-bottom:-1px}
.tabs a:hover{color:var(--ink);border-bottom-color:var(--line)}.tabs a[aria-current="page"]{color:var(--ink);font-weight:700;border-bottom-color:var(--chart)}
.groups{display:grid;gap:1rem;grid-template-columns:repeat(auto-fit,minmax(min(21rem,100%),1fr));margin:0 0 1rem}.groups>.panel{margin:0}.groups h2{font-size:1.05rem}
section.panel>h3{margin:1.25rem 0 .5rem;padding-top:.9rem;border-top:1px solid var(--line-2)}section.panel>h2+h3{border-top:0;padding-top:0;margin-top:.5rem}
.panel>:last-child{margin-bottom:0}
.attention{list-style:none;margin:0;padding:0}.attention li{display:flex;flex-wrap:wrap;gap:.5rem 1rem;align-items:center;justify-content:space-between;padding:.6rem 0;border-bottom:1px solid var(--line-2)}
.attention li:last-child{border-bottom:0}
.filter{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem 1rem;margin:0 0 .75rem}.filter label{margin:0;display:flex;align-items:center;gap:.5rem;flex:1 1 16rem}.filter input{flex:1;min-width:0}
.filter output{color:var(--ink-3);font-size:.88rem}
.chart{margin:0}.chart figcaption{font-weight:600;margin-bottom:.5rem}.chart svg{display:block;width:100%;max-width:100%;height:auto;overflow:visible}
.chart .axis{stroke:var(--line);stroke-width:1}.chart .grid-line{stroke:var(--line-2);stroke-width:1}.chart text{fill:var(--ink-3);font-size:12px}
.mark-good{fill:var(--good)}.mark-warning{fill:var(--warning)}.mark-critical{fill:var(--critical)}.mark-neutral{fill:url(#sdc-hatch)}.mark-brand,.mark-info{fill:var(--brand)}.track{fill:var(--line-2)}
.chart .mark-brand{fill:var(--chart)}
.heat-0{fill:var(--heat-0)}.heat-1{fill:var(--heat-1)}.heat-2{fill:var(--heat-2)}.heat-3{fill:var(--heat-3)}.heat-4{fill:var(--heat-4)}
.heat-scale{display:flex;align-items:center;gap:.25rem;font-size:.85rem;color:var(--ink-3);margin:.5rem 0 0;padding:0;list-style:none}.heat-scale .swatch{border:1px solid var(--line)}
.swatch.heat-0{background:var(--heat-0)}.swatch.heat-1{background:var(--heat-1)}.swatch.heat-2{background:var(--heat-2)}.swatch.heat-3{background:var(--heat-3)}.swatch.heat-4{background:var(--heat-4)}
.chart .mark{cursor:default}.chart .mark:hover,.chart .mark:focus,.chart .mark.is-active{opacity:.82}.chart .mark:focus{outline:none}.chart .mark:focus-visible rect{stroke:var(--focus);stroke-width:3}
.vitals{display:flex;flex-wrap:wrap;gap:.75rem;margin:0 0 1rem;padding:0;list-style:none}
.vitals a{display:flex;align-items:center;gap:.6rem;padding:.5rem .9rem .5rem .5rem;border:1px solid var(--line);border-radius:999px;background:var(--surface);text-decoration:none;color:var(--ink);box-shadow:var(--shadow);min-height:44px}
.vitals a:hover{border-color:var(--brand)}.vitals .vital-name{font-weight:600;overflow-wrap:anywhere}.vitals .vital-note{display:block;font-size:.82rem;color:var(--ink-3)}
.vital{width:44px;height:44px;flex:none;display:block}.vital path{fill:none;stroke-width:6;stroke-linecap:butt}.vital text{font-size:13px;text-anchor:middle;fill:var(--ink)}
.ring-good{stroke:var(--good)}.ring-warning{stroke:var(--warning)}.ring-critical{stroke:var(--critical)}.ring-info{stroke:var(--brand)}.ring-neutral{stroke:var(--neutral);stroke-dasharray:3 3}
.device-card .card-head{display:flex;align-items:center;gap:.6rem}
.river svg{max-width:64rem}.river .lane-line{stroke:var(--line-2);stroke-width:1}.river .day-line{stroke:var(--line);stroke-width:1;stroke-dasharray:2 3}.river .hit{fill:transparent}.river .lane-label{fill:var(--ink-2)}
.chart .mark:focus-visible circle{stroke:var(--focus);stroke-width:3}
.hatch-bg{fill:var(--hatch-bg)}.hatch-line{stroke:var(--hatch-line);stroke-width:2}
.legend{list-style:none;margin:.5rem 0 0;padding:0;display:flex;flex-wrap:wrap;gap:.25rem 1rem;font-size:.9rem}.legend li{display:flex;align-items:center;gap:.4rem}
.swatch{width:.8rem;height:.8rem;border-radius:2px;display:inline-block}.swatch.tone-good{background:var(--good)}.swatch.tone-warning{background:var(--warning)}.swatch.tone-critical{background:var(--critical)}
.swatch.tone-neutral{background:repeating-linear-gradient(45deg,var(--hatch-bg) 0 2px,var(--hatch-line) 2px 4px)}.swatch.brand,.swatch.tone-info{background:var(--brand)}
.meter-row svg{display:block;width:100%}
.axis-labels{display:flex;flex-wrap:wrap;justify-content:space-between;gap:.25rem 1rem;margin:.25rem 0 0;font-size:.85rem;color:var(--ink-3);font-variant-numeric:tabular-nums}
details.data{margin-top:.5rem;font-size:.9rem}details.data summary{cursor:pointer;color:var(--link);min-height:44px;display:flex;align-items:center}
.meter-row{margin:.75rem 0}.meter-row .meter-head{display:flex;flex-wrap:wrap;justify-content:space-between;gap:.25rem 1rem;font-size:.92rem}
.flag-list{list-style:none;margin:0;padding:0;display:grid;gap:.5rem;grid-template-columns:repeat(auto-fit,minmax(min(15rem,100%),1fr))}
.flag-list li{display:flex;justify-content:space-between;align-items:center;gap:.75rem;border:1px solid var(--line-2);border-radius:.375rem;padding:.55rem .75rem}
label{display:block;margin:.75rem 0}input,select,textarea{font:inherit;padding:.5rem;max-width:100%;border:1px solid var(--line);border-radius:.25rem;background:var(--surface);color:var(--ink)}
button{font:inherit;min-height:44px;padding:.5rem 1rem;background:var(--brand);color:var(--brand-ink);border:0;border-radius:.25rem;cursor:pointer}
button:hover{background:var(--brand-hover)}button:disabled{opacity:.6;cursor:progress}
button.danger{background:var(--critical)}button.danger:hover{filter:brightness(.9)}
button.tool{min-height:36px}button.tool:hover{background:var(--surface-2)}
a:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible,button:focus-visible,summary:focus-visible,.mark:focus-visible{outline:3px solid var(--focus);outline-offset:3px}
pre{white-space:pre-wrap;overflow-wrap:anywhere}.provision-bundle{width:100%}code{overflow-wrap:anywhere}
.warning{border-left:4px solid var(--warning);padding:.75rem;background:var(--warning-bg);color:var(--ink)}
#result{white-space:pre-wrap;overflow-wrap:anywhere;min-height:2rem;margin:1rem 0 0}#result:not(:empty){padding:.75rem 1rem;border:1px solid var(--line);border-radius:.375rem;background:var(--surface)}
form{border:1px solid var(--line);border-radius:.5rem;padding:1rem;margin:.75rem 0;background:var(--surface-2);max-width:46rem}form p{margin:.25rem 0 .5rem}form button{margin-top:.5rem}
form label{margin:.5rem 0;font-weight:600;font-size:.92rem;color:var(--ink-2)}form label:has(input[type="checkbox"]),form label:has(input[type="radio"]){font-weight:400;font-size:1rem;color:var(--ink)}
form label input:not([type="checkbox"]):not([type="radio"]),form label select,form label textarea{display:block;width:100%;margin-top:.3rem;font-weight:400;font-size:1rem} form .choices{display:flex;flex-wrap:wrap;gap:.1rem 1rem} form .choices label{margin:.15rem 0;flex:none}
form:has(button.danger){border-color:var(--critical-line);background:var(--critical-bg)}
article{border:1px solid var(--line);border-radius:.5rem;padding:1rem;margin:.75rem 0;background:var(--surface)}article>h3:first-child{margin-top:0}
.scroll{border:1px solid var(--line);border-radius:.5rem}.scroll table tr:last-child>td{border-bottom:0}.scroll caption{padding:.6rem .7rem .4rem}
table tr:first-child>th{background:var(--surface-2);font-size:.88rem;color:var(--ink-2)}
@media (min-width:64rem){:root[data-wide] .side{display:none}:root[data-wide] .app{grid-template-columns:1fr}}
.flow>*{break-inside:avoid}.flow>*:has(th:nth-child(5)),.flow>*:has(.river),.flow>.grid-2,.flow>.flow-heading{column-span:all}
.flow-heading{margin:.35rem 0 .15rem;color:var(--ink-2);font-size:1.05rem}
@media (min-width:92rem){.flow{columns:2;column-gap:1rem}}
@media (min-width:76rem){:root[data-wide] .flow{columns:2;column-gap:1rem}}
@media (max-width:63.99rem){[data-wide-toggle]{display:none}:root[data-nav="closed"] .side nav{display:none}:root[data-nav="closed"] .side{padding:.6rem 1rem}:root[data-nav="closed"] .scope{margin:0}}
@media (min-width:64rem){[data-nav-toggle]{display:none}}
.ico{width:1.15em;height:1.15em;flex:none;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;vertical-align:-.2em}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
.tool.icon-only{padding:.35rem .55rem}
details.hint>summary{position:absolute;top:.55rem;right:.55rem;list-style:none;display:flex;align-items:center;justify-content:center;width:36px;height:36px;border-radius:999px;color:var(--ink-3);cursor:pointer}
details.hint>summary::-webkit-details-marker,details.note>summary::-webkit-details-marker{display:none}
details.hint>summary:hover,details.hint[open]>summary{background:var(--surface-2);color:var(--ink)}
details.hint>p{margin:0 0 .75rem;padding:.5rem .75rem;border-left:3px solid var(--line);background:var(--surface-2)}
details.note{margin:0 0 1rem;font-size:.92rem;color:var(--ink-2)}
details.note>summary{display:inline-flex;align-items:center;gap:.4rem;min-height:36px;cursor:pointer;color:var(--ink-3);list-style:none;padding:.1rem .8rem .1rem .55rem;border:1px solid var(--line);border-radius:999px;background:var(--surface)}
details.note>summary:hover,details.note[open]>summary{color:var(--ink);border-color:var(--brand)}
.note-body{margin:.5rem 0 0;padding:.75rem 1rem;border:1px solid var(--line-2);border-radius:.5rem;background:var(--surface);max-width:80ch}.note-body>:first-child{margin-top:0}.note-body>:last-child{margin-bottom:0}
form details.note,article details.note{margin:.25rem 0 .5rem}
.actions{display:grid;gap:1rem;grid-template-columns:repeat(auto-fit,minmax(min(19rem,100%),1fr));align-items:start;margin:.75rem 0}.actions>form{margin:0;max-width:none}
button .ico{margin-right:.4rem}
time{white-space:nowrap}p>label{display:inline;margin:0 .5rem 0 0}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(2.75rem,1fr));gap:.35rem;margin:0 0 .5rem;padding:0;list-style:none}
.tiles :is(a,span[role]){display:flex;align-items:center;justify-content:center;aspect-ratio:1;min-height:44px;border-radius:.375rem;border:1px solid var(--line);text-decoration:none;font-size:1rem}
.tiles .tone-good{background:var(--good-bg);color:var(--good-ink);border-color:var(--good-line)}.tiles .tone-warning{background:var(--warning-bg);color:var(--warning-ink);border-color:var(--warning-line)}
.tiles .tone-critical{background:var(--critical-bg);color:var(--critical-ink);border-color:var(--critical-line)}.tiles .tone-neutral,.tiles .tone-info{background:repeating-linear-gradient(45deg,var(--neutral-bg) 0 4px,var(--surface) 4px 8px);color:var(--neutral-ink);border-color:var(--neutral-line)}
.tiles a:hover{border-color:var(--brand);box-shadow:0 0 0 2px var(--brand)}
.mini{display:block;width:100%;min-width:6rem;height:10px}
.strip text{font-size:9px}
.fresh{display:flex;align-items:center;gap:.5rem}.fresh .meta{margin:0}.tool.stale{background:var(--warning-bg);color:var(--warning-ink);border-color:var(--warning-line)}
.chips{display:inline-flex;flex-wrap:wrap;gap:.4rem}.chip{display:inline-flex;align-items:center;gap:.4rem;min-height:32px;padding:.15rem .7rem;border-radius:999px;font-size:.88rem;background:var(--surface);color:var(--ink-2);border:1px solid var(--line);border-left-width:4px}.chip span{font-variant-numeric:tabular-nums;font-weight:600}.chip.tone-critical{border-left-color:var(--critical)}.chip.tone-warning{border-left-color:var(--warning)}.chip.tone-good{border-left-color:var(--good)}.chip.tone-neutral{border-left-color:var(--neutral)}.chip[aria-pressed="true"]{background:var(--ink);color:var(--surface);border-color:var(--ink)}
.table-tools{display:flex;justify-content:flex-end;margin:.5rem 0 0}.table-tools .tool{font-size:.82rem;min-height:30px;padding:.2rem .6rem}
.pager{display:flex;flex-wrap:wrap;gap:.5rem 1.25rem;align-items:center;margin:1rem 0}
.chart:has(>.empty){display:flex;flex-wrap:wrap;align-items:baseline;gap:.15rem 1rem;margin:.35rem 0}.chart:has(>.empty) figcaption{margin:0}.chart>.empty{padding:0;border:0;background:none;font-size:.92rem}
@media (max-width:36rem){.grid.kpis{grid-template-columns:repeat(2,minmax(0,1fr));gap:.6rem}.kpi{padding:.75rem}.kpi-value{font-size:1.6rem}}
@media (max-width:36rem){.telemetry-kpis .grid.kpis{grid-template-columns:1fr}}
@media (max-width:36rem){dl{display:block}dt{margin-top:.6rem}.topbar .crumb,.topbar kbd{display:none}}
.device-cards{display:grid;gap:1rem;grid-template-columns:repeat(auto-fill,minmax(min(17rem,100%),1fr))}
.device-card{background:var(--surface);border:1px solid var(--line);border-radius:.5rem;padding:1rem;min-width:0}
.device-card h3{margin:0;font-size:1.05rem;overflow-wrap:anywhere}
.card-pills{display:flex;flex-wrap:wrap;gap:.35rem;margin:.4rem 0 .6rem}
.card-pills .pill{white-space:normal;text-align:left}
.tip{position:fixed;z-index:10;pointer-events:none;max-width:18rem;padding:.4rem .6rem;border-radius:.375rem;background:var(--ink);color:var(--bg);font-size:.85rem;line-height:1.4;box-shadow:0 4px 12px rgba(0,0,0,.25)}
.tip span{display:block}.tip .tip-more{opacity:.8;font-size:.8rem;margin-top:.15rem}.tip strong{display:block;font-size:1rem;font-variant-numeric:tabular-nums}
dialog.palette{width:min(36rem,calc(100vw - 2rem));max-height:min(32rem,80vh);padding:0;border:1px solid var(--line);border-radius:.75rem;background:var(--surface);color:var(--ink);box-shadow:0 20px 50px rgba(0,0,0,.3);margin-top:10vh}
dialog.palette::backdrop{background:var(--overlay)}
.palette input{width:100%;border:0;border-bottom:1px solid var(--line);border-radius:0;padding:1rem 1.25rem;font-size:1.05rem;background:transparent}.palette input:focus-visible{outline:none;border-bottom-color:var(--focus)}
.palette ul{list-style:none;margin:0;padding:.5rem;overflow-y:auto;max-height:calc(min(32rem,80vh) - 7rem)}
.palette li[role="option"]{display:flex;justify-content:space-between;gap:1rem;padding:.55rem .75rem;border-radius:.375rem;cursor:pointer}
.palette li[aria-selected="true"]{background:var(--info-bg);color:var(--ink);outline:1px solid var(--info-line)}
.palette li .group{color:var(--ink-3);font-size:.82rem;white-space:nowrap}.palette .palette-foot{margin:0;padding:.5rem 1.25rem;border-top:1px solid var(--line-2);font-size:.82rem;color:var(--ink-3)}
@media (min-width:64rem){.app{grid-template-columns:15.5rem 1fr}.side{position:sticky;top:0;height:100vh;overflow-y:auto}.nav-group ul{display:block}}
@media (prefers-reduced-motion:no-preference){
.grow-x{transform-box:fill-box;transform-origin:left center;animation:sdc-grow-x .6s cubic-bezier(.2,.7,.2,1) both}
.grow-y{transform-box:fill-box;transform-origin:center bottom;animation:sdc-grow-y .5s cubic-bezier(.2,.7,.2,1) both}
.fade-in{animation:sdc-fade .35s ease-out both}
@keyframes sdc-grow-x{from{transform:scaleX(0)}to{transform:scaleX(1)}}@keyframes sdc-grow-y{from{transform:scaleY(0)}to{transform:scaleY(1)}}
@keyframes sdc-fade{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:none}}}
@media (forced-colors:active){.chart .mark,.track{stroke:CanvasText;stroke-width:1}.pill,.kpi,.panel,.banner{border:1px solid CanvasText}.swatch{border:1px solid CanvasText}.tip{border:1px solid CanvasText}}
@media print{.side,.topbar,.toc,.filter,details.hint>summary{display:none}.app{display:block}}`;

// [href, label, key, feature flag, icon]. The portfolio entry is absolute: it sits above any one installation.
const PORTFOLIO=['全体',[['/tenants','接続先一覧','tenants','customer','tenants'],['/access','全顧客の閲覧権限','access','access','shield']]];
const NAV=[
  ['状態監視',[['/','概要','overview',null,'overview'],['/devices','端末一覧','devices',null,'devices']]],
  ['登録と配布',[['/enrollments','端末登録','enrollments',null,'enroll'],['/provisioning','初回設定の配布','provisioning','provision','provision'],['/rollouts','段階配信','rollouts','rollout','rollout'],['/auto','自動更新の運用','auto','auto','rollout']]],
  ['支援',[['/support','サポート案件','support','support','support'],['/web/observations','Web認証・権限の観測','web','web','web']]],
  ['記録',[['/audit','監査','audit',null,'audit'],['/tenancy','テナント管理','tenancy','tenancy','tenants']]],
];
/** Grouped navigation; optional entries appear only when their feature flag is on. Existing hrefs are unchanged. */
export function navigation(prefix='',active='',flags={}) {
  // The portfolio page belongs to no installation, so it shows only itself (and the way back to the operator's own scope when that is theirs).
  const groups=flags.portfolio?[PORTFOLIO,...(flags.self?[['自社',[['/','概要','overview',null,'overview']]]]:[])]:[PORTFOLIO,...NAV];
  return `<nav aria-label="主ナビゲーション">${groups.map(([group,items])=>{
    const shown=items.filter(([, , , flag])=>!flag||flags[flag]);
    return shown.length?`<section class="nav-group"><h2>${escapeHTML(group)}</h2><ul>${shown.map(([href,text,key,,ic])=>`<li><a href="${attr(group===PORTFOLIO[0]||flags.portfolio?href:prefix+href)}"${key===active?' aria-current="page"':''}>${icon(ic)}${escapeHTML(text)}</a></li>`).join('')}</ul></section>`:'';
  }).join('')}</nav>`;
}

/**
 * Progressive enhancement for every Console page, serialized into the page's single nonce'd <script>.
 * Without it every value stays readable (native <title> tooltips, table views, plain links); it adds:
 * theme choice, a command palette over every screen/section/item, a page table of contents, chart tooltips
 * with arrow-key navigation, sortable tables and list filters. Untrusted labels only ever go through textContent.
 */
function consoleRuntime() {
  const $=(s,r=document)=>r.querySelector(s),$$=(s,r=document)=>[...r.querySelectorAll(s)];
  const store={get(k){try{return localStorage.getItem(k);}catch{return null;}},set(k,v){try{v?localStorage.setItem(k,v):localStorage.removeItem(k);}catch{}}};
  const norm=s=>String(s||'').normalize('NFKC').toLowerCase();
  // Theme: auto follows the OS; the explicit choice is a per-viewer convenience only.
  const THEMES=[['','自動'],['light','ライト'],['dark','ダーク']];
  const applyTheme=t=>{if(t)document.documentElement.dataset.theme=t;else delete document.documentElement.dataset.theme;const b=$('[data-theme-toggle]');if(b){const l=(THEMES.find(x=>x[0]===t)||THEMES[0])[1];b.querySelector('span').textContent='表示: '+l;b.title='配色: '+l;b.setAttribute('aria-label','配色を切り替え（現在: '+l+'）');}};
  applyTheme(store.get('sdc-theme')||'');
  $$('[data-enhanced]').forEach(e=>{e.hidden=false;});
  // Full-width mode hides the side navigation (every screen stays reachable through the command palette).
  const applyWide=on=>{if(on)document.documentElement.dataset.wide='1';else delete document.documentElement.dataset.wide;const b=$('[data-wide-toggle]');if(b){const l=on?'メニューを表示':'全幅で表示';b.querySelector('span').textContent=l;b.title=l;b.setAttribute('aria-pressed',String(!!on));}};
  applyWide(store.get('sdc-wide')==='1');
  document.addEventListener('click',e=>{if(!e.target.closest('[data-wide-toggle]'))return;const on=!document.documentElement.dataset.wide;store.set('sdc-wide',on?'1':'');applyWide(on);});
  document.addEventListener('click',e=>{const b=e.target.closest('[data-theme-toggle]');if(!b)return;const cur=document.documentElement.dataset.theme||'';const next=THEMES[(THEMES.findIndex(x=>x[0]===cur)+1)%THEMES.length][0];store.set('sdc-theme',next);applyTheme(next);});
  // Narrow screens: the navigation starts folded behind a menu button (without script it simply stays visible).
  const navBtn=$('[data-nav-toggle]');
  if(navBtn){const applyNav=open=>{if(open)delete document.documentElement.dataset.nav;else document.documentElement.dataset.nav='closed';navBtn.setAttribute('aria-expanded',String(open));};
    applyNav(false);navBtn.addEventListener('click',()=>applyNav(document.documentElement.dataset.nav==='closed'));}
  // Page table of contents from the panels actually rendered.
  const sections=$$('main section.panel[id]').filter(s=>$('h2',s));
  const toc=$('nav.toc');
  if(toc&&sections.length>=3){const main=$('main');let anchor=sections[0];while(anchor.parentElement&&anchor.parentElement!==main)anchor=anchor.parentElement;if(anchor.parentElement===main)main.insertBefore(toc,anchor);const ul=$('ul',toc);for(const s of sections){const li=document.createElement('li'),a=document.createElement('a');a.href='#'+s.id;a.textContent=$('h2',s).textContent;li.append(a);ul.append(li);}toc.hidden=false;
    if('IntersectionObserver'in window){const links=new Map($$('a',toc).map(a=>[a.hash.slice(1),a]));const io=new IntersectionObserver(es=>{for(const en of es){if(en.isIntersecting){links.forEach(a=>a.removeAttribute('aria-current'));links.get(en.target.id)?.setAttribute('aria-current','true');}}},{rootMargin:'-20% 0px -70% 0px'});sections.forEach(s=>io.observe(s));}}
  // Chart tooltips: the native <title> becomes the shared tooltip so values show once, on hover and on focus alike.
  const tip=document.createElement('div');tip.className='tip';tip.hidden=true;tip.setAttribute('aria-hidden','true');document.body.append(tip);
  for(const m of $$('.chart .mark')){const t=m.querySelector('title');m.dataset.tip=t?t.textContent:(m.getAttribute('aria-label')||'');t?.remove();}
  const show=(m,x,y)=>{const [text,...more]=(m.dataset.tip||'').split('\n'),i=text.lastIndexOf(': ');tip.replaceChildren();if(i>0){const s=document.createElement('strong');s.textContent=text.slice(i+2);const l=document.createElement('span');l.textContent=text.slice(0,i);tip.append(s,l);}else tip.textContent=text;for(const line of more){const d=document.createElement('span');d.className='tip-more';d.textContent=line;tip.append(d);}
    tip.hidden=false;const w=tip.offsetWidth,h=tip.offsetHeight;tip.style.left=Math.max(8,Math.min(innerWidth-w-8,x-w/2))+'px';tip.style.top=(y-h-12<8?y+20:y-h-12)+'px';$$('.chart .mark.is-active').forEach(e=>e.classList.remove('is-active'));m.classList.add('is-active');};
  const hide=()=>{tip.hidden=true;$$('.chart .mark.is-active').forEach(e=>e.classList.remove('is-active'));};
  document.addEventListener('pointermove',e=>{const m=e.target.closest?.('.chart .mark');m?show(m,e.clientX,e.clientY):tip.hidden||hide();});
  document.addEventListener('focusin',e=>{const m=e.target.closest?.('.chart .mark');if(m){const r=m.getBoundingClientRect();show(m,r.left+r.width/2,r.top);}else hide();});
  document.addEventListener('scroll',hide,{passive:true});
  // One tab stop per chart; arrow keys walk its marks (roving tabindex).
  for(const svg of $$('.chart svg[role="group"]')){const marks=$$('.mark',svg);if(marks.length<2)continue;marks.forEach((m,i)=>m.setAttribute('tabindex',i?'-1':'0'));
    svg.addEventListener('keydown',e=>{const i=marks.indexOf(e.target.closest('.mark'));if(i<0)return;const k={ArrowRight:1,ArrowDown:1,ArrowLeft:-1,ArrowUp:-1}[e.key];let n=k?i+k:e.key==='Home'?0:e.key==='End'?marks.length-1:-1;if(n<0)return;e.preventDefault();n=Math.max(0,Math.min(marks.length-1,n));marks[i].setAttribute('tabindex','-1');marks[n].setAttribute('tabindex','0');marks[n].focus();});}
  // Sortable tables: header buttons, aria-sort, numeric-aware comparison (data-sort wins over text).
  const val=td=>td?(td.dataset.sort??td.textContent.trim()):'';
  for(const table of $$('table[data-sortable]')){const ths=$$('thead th',table);ths.forEach((th,col)=>{const b=document.createElement('button');b.type='button';b.className='sort';b.append(...th.childNodes);th.append(b);
    b.addEventListener('click',()=>{const dir=th.getAttribute('aria-sort')==='ascending'?'descending':'ascending';ths.forEach(h=>h.removeAttribute('aria-sort'));th.setAttribute('aria-sort',dir);const body=table.tBodies[0];
      // 比べ方は列ごとに1つ: 空でない値がすべて数値なら数値、そうでなければ版番号も扱える文字列比較。
      const num=v=>Number(v.replaceAll(',','')),values=[...body.rows].map(r=>val(r.cells[col])),numeric=values.every(v=>v===''||Number.isFinite(num(v)));
      const rows=[...body.rows].sort((a,c)=>{const x=val(a.cells[col]),y=val(c.cells[col]);const r=numeric?(x===''?-Infinity:num(x))-(y===''?-Infinity:num(y))||0:x.localeCompare(y,'ja',{numeric:true});return dir==='ascending'?r:-r;});body.append(...rows);});});}
  // Filters: narrow rows/cards/items of the target in place and announce the count.
  for(const input of $$('input[data-filter]')){const target=document.getElementById(input.dataset.filter),out=input.closest('.filter')?.querySelector('output');if(!target)continue;
    const items=()=>$$('tbody tr, .device-card, ul.attention > li, ul.tiles > li',target);
    const chips=$$('[data-filter-key]',input.closest('.filter'));let key='';
    const apply=()=>{const q=norm(input.value).split(/\s+/).filter(Boolean);let n=0;const all=items();for(const it of all){const t=norm(it.textContent);it.hidden=!(q.every(w=>t.includes(w))&&(!key||it.dataset.key===key));if(!it.hidden)n++;}if(out)out.textContent=q.length||key?n+' / '+all.length+' 件を表示':'';};
    input.addEventListener('input',apply);
    for(const chip of chips)chip.addEventListener('click',()=>{key=key===chip.dataset.filterKey?'':chip.dataset.filterKey;chips.forEach(c=>c.setAttribute('aria-pressed',String(c.dataset.filterKey===key)));apply();});}
  // CSV of the rows currently shown (after sort and filter). Cells that a spreadsheet would run as a formula are quoted as text.
  document.addEventListener('click',e=>{const b=e.target.closest('[data-csv]');if(!b)return;const table=b.closest('.table-tools')?.previousElementSibling?.querySelector('table');if(!table)return;
    const read=n=>n.nodeType===3?n.nodeValue:n.nodeType!==1||n.getAttribute('aria-hidden')==='true'?'':n.nodeName==='BR'?'\n':[...n.childNodes].map(read).join('');
    const text=c=>{const v=read(c).trim()||c.querySelector('[aria-label]')?.getAttribute('aria-label')||'';return '"'+(/^[=+\-@]/.test(v)?"'"+v:v).replaceAll('"','""')+'"';};
    const lines=[[...table.tHead.rows[0].cells],...[...table.tBodies[0].rows].filter(r=>!r.hidden).map(r=>[...r.cells])].map(r=>r.map(text).join(','));
    const link=document.createElement('a'),url=URL.createObjectURL(new Blob(['\ufeff'+lines.join('\r\n')+'\r\n'],{type:'text/csv'}));link.href=url;link.download='csdc-'+(table.parentElement.id||'table')+'-'+new Date().toISOString().slice(0,10)+'.csv';link.hidden=true;document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);});
  // Age of this view: the page never refreshes itself (each load is an audited read), so show how old it is and offer a reload.
  const reload=$('[data-reload]');
  if(reload){const t0=Date.now(),age=$('[data-age]');setInterval(()=>{const m=Math.floor((Date.now()-t0)/60000);if(age)age.textContent=m?' · '+m+'分経過':'';reload.classList.toggle('stale',m>=5);},30000);reload.addEventListener('click',()=>location.reload());}
  // Command palette: every screen in the navigation, every section on this page and every listed item, one keystroke away.
  const dlg=$('dialog.palette');
  if(dlg&&dlg.showModal){const input=$('input',dlg),list=$('ul',dlg);let entries=[],sel=0;
    const collect=()=>[...$$('nav[aria-label="主ナビゲーション"] a').map(a=>({label:a.textContent,group:'画面 · '+(a.closest('.nav-group')?.querySelector('h2')?.textContent||''),href:a.getAttribute('href')})),
      ...sections.map(s=>({label:$('h2',s).textContent,group:'このページ',href:'#'+s.id})),
      ...$$('[data-search-item]').map(a=>({label:a.dataset.searchItem||a.textContent,group:a.dataset.searchGroup||'項目',href:a.getAttribute('href')}))].filter(e=>e.href);
    const render=()=>{const q=norm(input.value).split(/\s+/).filter(Boolean);const seen=new Set();entries=collect().filter(e=>{const k=e.href+'|'+e.label;if(seen.has(k))return false;seen.add(k);const t=norm(e.label+' '+e.group);return q.every(w=>t.includes(w));}).slice(0,50);
      sel=Math.min(sel,Math.max(0,entries.length-1));list.replaceChildren(...entries.map((e,i)=>{const li=document.createElement('li'),a=document.createElement('span'),g=document.createElement('span');li.id='palette-opt-'+i;li.setAttribute('role','option');li.setAttribute('aria-selected',String(i===sel));a.textContent=e.label;g.className='group';g.textContent=e.group;li.append(a,g);li.addEventListener('click',()=>go(i));return li;}));
      if(!entries.length){const li=document.createElement('li');li.textContent='一致する項目はありません。';list.append(li);}input.setAttribute('aria-activedescendant',entries.length?'palette-opt-'+sel:'');list.children[sel]?.scrollIntoView({block:'nearest'});};
    const go=i=>{const e=entries[i];if(!e)return;dlg.close();if(e.href.startsWith('#')){const t=document.getElementById(e.href.slice(1));t?.scrollIntoView({block:'start'});t?.querySelector('h2')?.setAttribute('tabindex','-1');t?.querySelector('h2')?.focus();history.replaceState(null,'',e.href);}else location.href=e.href;};
    const open=()=>{input.value='';sel=0;render();dlg.showModal();input.focus();};
    input.addEventListener('input',()=>{sel=0;render();});
    input.addEventListener('keydown',e=>{if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();sel=(sel+(e.key==='ArrowDown'?1:-1)+entries.length)%Math.max(1,entries.length);render();}else if(e.key==='Enter'){e.preventDefault();go(sel);}else if(e.key==='Escape'){e.preventDefault();dlg.close();}});
    dlg.addEventListener('click',e=>{if(e.target===dlg)dlg.close();});
    document.addEventListener('click',e=>{if(e.target.closest('[data-palette-open]'))open();});
    document.addEventListener('keydown',e=>{const typing=/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName)||document.activeElement?.isContentEditable;
      if((e.key==='k'||e.key==='K')&&(e.metaKey||e.ctrlKey)){e.preventDefault();dlg.open?dlg.close():open();}else if(e.key==='/'&&!typing&&!dlg.open){e.preventDefault();open();}else if(e.key==='Escape')hide();});}
}
// Runs after the page's form script and inside try/catch: a failing enhancement must never take save/approve handlers down with it.
// Wranglerのbundleは関数名を保つため本体へ __name(...) を挿入する。文字列化した先のブラウザーには無いので、同じ形の恒等関数を渡す。
// minifyすると補助関数が別名になり渡せないため、配備で --minify を使わない。
export const RUNTIME=`try{((__name)=>{(${consoleRuntime.toString()})();})(f=>f);}catch(e){}`;

/** Full document body; the caller keeps its Response headers (CSP/no-store) and supplies its existing form script unchanged. */
export function shell({title,content,csrf,nonce,prefix='',active='',flags={},script='',updatedAt=''}) {
  const where=flags.portfolio?'接続先一覧':prefix?prefix.split('/').slice(2).join(' / '):'自社';
  return `<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><meta name="csrf" content="${attr(csrf)}"><title>${escapeHTML(title)} | CSDC</title>
<style nonce="${attr(nonce)}">${STYLES}</style>
<a class="skip" href="#main">本文へ移動</a><div class="app"><header class="side"><strong class="brand">${icon('shield')}CSDC</strong><span class="scope">${escapeHTML(where)}</span>${navigation(prefix,active,flags)}</header>
<div class="content"><div class="topbar"><button type="button" class="tool icon-only" data-nav-toggle data-enhanced hidden aria-expanded="false" aria-label="メニュー">${icon('menu')}</button><span class="crumb">${escapeHTML(where===title?title:`${where} / ${title}`)}</span><button type="button" class="tool" data-palette-open data-enhanced hidden aria-keyshortcuts="Control+K Meta+K /">${icon('search')}<span>検索</span><kbd>Ctrl K</kbd></button><button type="button" class="tool icon-only" data-wide-toggle data-enhanced hidden aria-pressed="false" title="全幅で表示">${icon('expand')}<span class="sr">全幅で表示</span></button><button type="button" class="tool icon-only" data-theme-toggle data-enhanced hidden title="配色: 自動">${icon('theme')}<span class="sr">表示: 自動</span></button></div>
<main id="main"><div class="page-head"><h1>${escapeHTML(title)}</h1>${updatedAt?`<div class="fresh"><p class="meta" title="最終更新">${icon('clock')} ${escapeHTML(updatedAt)}<span data-age></span></p><button type="button" class="tool icon-only" data-reload data-enhanced hidden title="再読み込み">${icon('refresh')}<span class="sr">再読み込み</span></button></div>`:''}</div><nav class="toc" aria-label="このページの構成" hidden><ul></ul></nav>${sectionize(content)}<p id="result" role="status" aria-live="polite"></p><noscript><p class="warning">この画面のフォーム操作にはJavaScriptが必要です。閲覧はできますが、保存・承認・発行は実行できません。</p></noscript></main></div></div>
<dialog class="palette" aria-label="画面・項目を検索"><input type="search" role="combobox" aria-expanded="true" aria-controls="palette-list" aria-autocomplete="list" placeholder="画面・セクション・端末" autocomplete="off"><ul id="palette-list" role="listbox" aria-label="候補"></ul><p class="palette-foot">↑↓ で選択 · Enter で移動 · Esc で閉じる</p></dialog>${hatchDefs()}<script nonce="${attr(nonce)}">${script}
;${RUNTIME}</script></html>`;
}

// One shared pattern so "unknown/never seen" is never conveyed by gray alone.
function hatchDefs() {
  return '<svg width="0" height="0" aria-hidden="true" focusable="false" class="defs"><defs><pattern id="sdc-hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect class="hatch-bg" width="6" height="6"></rect><line class="hatch-line" x1="0" y1="0" x2="0" y2="6"></line></pattern></defs></svg>';
}

export function pill(kind,text,title='') {const t=tone(kind);return `<span class="pill tone-${t}"${title?` title="${attr(title)}"`:''}><span aria-hidden="true">${TONES[t].icon}</span>${escapeHTML(text??TONES[t].label)}</span>`;}
// A panel's explanation is one click away behind an info button instead of a paragraph under every heading.
const hint=text=>`<details class="hint"><summary>${icon('info')}<span class="sr">補足</span></summary><p class="meta">${escapeHTML(text)}</p></details>`;
export function panel(title,content,{id='',description='',icon:ic=''}={}) {
  return `<section class="panel fade-in"${id?` id="${attr(id)}" aria-labelledby="${attr(id)}-h"`:''}><h2${id?` id="${attr(id)}-h"`:''}>${icon(ic)}${escapeHTML(title)}</h2>${description?hint(description):''}${content}</section>`;
}
/** Scope, retention and "what this does not prove" caveats: kept on the page, folded behind a labeled chip so the data comes first. html is trusted markup. */
export const note=(summary,html)=>`<details class="note"><summary>${icon('info')}${escapeHTML(summary)}</summary><div class="note-body">${html}</div></details>`;

/**
 * The page's one-line answer, above everything else: the worst tone among the items that need a person.
 * Counts are printed per tone, so the banner is never color-only and never claims "all clear" while something is unknown.
 */
export function statusBanner(items,{stats=[],anchor='attention'}={}) {
  const worst=items.reduce((w,i)=>TONE_RANK[tone(i.tone)]>TONE_RANK[w]?tone(i.tone):w,'good');
  const count=t=>items.filter(i=>tone(i.tone)===t).length;
  const head=worst==='critical'?'要対応の項目があります':worst==='warning'?'確認が必要な項目があります':worst==='good'?'人の確認が必要な項目はありません':'確認が必要な項目があります';
  const chips=[['critical','要対応'],['warning','注意'],['info','情報']].filter(([t])=>count(t)).map(([t,l])=>`<li>${pill(t,`${l} ${count(t)}件`)}</li>`).join('');
  return `<section class="banner tone-${worst}" role="status" aria-label="全体の状態"><span class="banner-icon" aria-hidden="true">${TONES[worst].icon}</span><div class="banner-text"><strong>${escapeHTML(head)}</strong>${stats.length?`<ul class="stats">${stats.map(x=>`<li>${icon(x.icon)}${escapeHTML(x.label)} <strong>${escapeHTML(x.value)}</strong></li>`).join('')}</ul>`:''}</div>${chips?`<ul class="chips">${chips}</ul>`:''}${items.length?`<a href="#${attr(anchor)}">要確認 ${icon('arrow')}</a>`:''}</section>`;
}

/** Inline trend for a KPI tile: one series, no axis, last point marked; the numbers stay in the tile and its hint. */
export function sparkline(values,label) {
  const v=values.map(num);if(v.length<2)return '';
  const w=100,h=28,max=Math.max(1,...v),step=w/(v.length-1),pts=v.map((y,i)=>[i*step,h-2-(h-4)*y/max]);
  const line=pts.map(([x,y])=>`${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
  return `<svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" role="img" aria-label="${attr(`${label}: 最小 ${Math.min(...v)} / 最大 ${Math.max(...v)} / 最新 ${v.at(-1)}`)}"><polygon class="spark-area" points="0,${h} ${line} ${w},${h}"></polygon><polyline class="spark-line" points="${line}"></polyline></svg>`;
}

export function kpi({label,value,unit='',hint='',tone:t='neutral',href='',trend=null,icon:ic=''}) {
  const v=`<p class="kpi-value">${escapeHTML(value)}${unit?`<small>${escapeHTML(unit)}</small>`:''}</p>`;
  return `<div class="kpi tone-${tone(t)}"><p class="kpi-label">${icon(ic)}${escapeHTML(label)}</p>${href?`<a href="${attr(href)}">${v}</a>`:v}${trend?sparkline(trend.values,trend.label??label):''}${hint?`<p class="kpi-hint">${escapeHTML(hint)}</p>`:''}</div>`;
}
export const kpiRow=items=>`<div class="grid kpis">${items.map(kpi).join('')}</div>`;

/** In-place text filter for a table, card list or attention list; hidden until the page script can run it. */
/** Search box over a table/list; chips ([{key,label,count,tone}]) add one-click narrowing by the row key given to table({keys}). */
export function filterBox({target,label='絞り込み',placeholder='キーワード',chips=[]}) {
  const group=chips.length?`<span class="chips" role="group" aria-label="状態で絞り込み">${chips.map(c=>`<button type="button" class="chip tone-${tone(c.tone)}" data-filter-key="${attr(c.key)}" aria-pressed="false">${escapeHTML(c.label)} <span>${num(c.count)}</span></button>`).join('')}</span>`:'';
  return `<div class="filter" data-enhanced hidden><label>${icon('search')}<span class="sr">${escapeHTML(label)}</span><input type="search" data-filter="${attr(target)}" placeholder="${attr(placeholder)}" autocomplete="off"></label>${group}<output aria-live="polite"></output></div>`;
}

/**
 * Accessible table: caption, scoped headers, a focusable scroll region and a mandatory empty message. Cells are escaped unless given as {html};
 * a cell may also be {html|text, sort} to sort by a raw value (e.g. epoch ms). sortable adds header sort buttons and a CSV export of the shown rows at runtime;
 * id lets a filterBox target it; keys (parallel to rows) lets its chips narrow by a row key.
 */
export function table({caption,columns,rows,empty,label=caption,className='',sortable=false,id='',keys=[]}) {
  if(!rows.length)return `<p class="empty">${escapeHTML(empty)}</p>`;
  const cell=(v,c)=>{const o=v&&typeof v==='object';const html=o&&'html'in v?v.html:escapeHTML(o&&'text'in v?v.text:v);const sort=o&&'sort'in v?` data-sort="${attr(v.sort)}"`:'';return `<td${c.num?' class="num"':''}${sort}>${html}</td>`;};
  return `<div class="scroll" role="region" aria-label="${attr(label)}" tabindex="0"${id?` id="${attr(id)}"`:''}><table${className?` class="${attr(className)}"`:''}${sortable?' data-sortable':''}><caption>${escapeHTML(caption)}</caption><thead><tr>${columns.map(c=>`<th scope="col"${c.num?' class="num"':''}>${escapeHTML(c.label)}</th>`).join('')}</tr></thead><tbody>${rows.map((r,n)=>`<tr${keys[n]?` data-key="${attr(keys[n])}"`:''}>${columns.map((c,i)=>cell(r[i],c)).join('')}</tr>`).join('')}</tbody></table></div>${sortable?`<p class="table-tools" data-enhanced hidden><button type="button" class="tool" data-csv>${icon('download')}<span>CSV</span></button></p>`:''}`;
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
    return `<g class="mark" tabindex="0" role="img" aria-label="${attr(`${p.bucket}: ${v}${unit}`)}"><title>${escapeHTML(`${p.bucket}: ${v}${unit}`)}</title><rect class="track" x="${x.toFixed(1)}" y="${top}" width="${bar.toFixed(1)}" height="${plot}" rx="3" opacity=".35"></rect>${h?`<rect class="mark-brand grow-y" x="${x.toFixed(1)}" y="${(top+plot-h).toFixed(1)}" width="${bar.toFixed(1)}" height="${h.toFixed(1)}" rx="3"></rect>`:''}</g>`;}).join('');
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
  const bars=items.map((it,i)=>{const w=Math.max(it.value?4:0,(width-labelW)*num(it.value)/max);return `<g class="mark" tabindex="0" role="img" aria-label="${attr(`${it.label}: ${num(it.value)}${unit}`)}"><title>${escapeHTML(`${it.label}: ${num(it.value)}${unit}`)}</title><rect class="track" x="0" y="${i*row+4}" width="${width}" height="16" rx="4" opacity=".35"></rect>${w?`<rect class="mark-${it.tone?tone(it.tone):'brand'} grow-x" x="0" y="${i*row+4}" width="${w.toFixed(1)}" height="16" rx="4"></rect>`:''}</g>`;}).join('');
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
export function deviceCards(items,{id=''}={}) {
  if(!items.length)return '<p class="empty">閲覧できる端末はありません。</p>';
  return `<div class="device-cards"${id?` id="${attr(id)}"`:''}>${items.map(d=>`<article class="device-card"><div class="card-head">${d.vitals?vitalGlyph(d.vitals,d.alias):''}<h3><a href="${attr(d.href)}" data-search-item="${attr(d.alias)}" data-search-group="端末">${escapeHTML(d.alias)}</a></h3></div><p class="card-pills">${(d.pills??[]).map(([t,txt])=>pill(t,txt)).join('')}</p>${d.facts?.length?facts(d.facts):''}</article>`).join('')}</div>`;
}

/**
 * Day × hour heatmap (e.g. audit events in JST): one sequential hue in five steps, 0 kept distinct from "few".
 * Each cell is a focusable mark with its exact count; the table view lists every row with its total and busiest hour.
 */
export function heatmap({key,title,rows,unit='件',hourNote='JST'}) {
  const id=figureId(key),max=Math.max(0,...rows.flatMap(r=>r.cells.map(num)));
  if(!rows.length||!max)return `<figure class="chart"><figcaption>${escapeHTML(title)}</figcaption><p class="empty">記録はありません。</p></figure>`;
  const labelW=48,top=2,cell=(600-labelW)/24,h=20,height=top+rows.length*h+18;
  const step=v=>!v?0:Math.min(4,1+Math.floor(3.999*v/max));
  const marks=rows.map((r,y)=>r.cells.map((raw,x)=>{const v=num(raw),text=`${r.label} ${String(x).padStart(2,'0')}時台: ${v}${unit}`;
    return `<g class="mark" tabindex="0" role="img" aria-label="${attr(text)}"><title>${escapeHTML(text)}</title><rect class="heat-${step(v)}" x="${(labelW+x*cell+1).toFixed(1)}" y="${top+y*h+1}" width="${(cell-2).toFixed(1)}" height="${h-2}" rx="3"></rect></g>`;}).join('')).join('');
  const labels=rows.map((r,y)=>`<text x="0" y="${top+y*h+h/2+4}">${escapeHTML(r.label)}</text>`).join('')+[0,6,12,18].map(x=>`<text x="${(labelW+x*cell+1).toFixed(1)}" y="${height-2}">${x}時</text>`).join('');
  const peak=r=>{const m=Math.max(...r.cells.map(num));return m?`${r.cells.map(num).indexOf(m)}時台（${m}${unit}）`:'—';};
  return `<figure class="chart" aria-labelledby="${id}"><figcaption id="${id}">${escapeHTML(title)}</figcaption><svg viewBox="0 0 600 ${height}" role="group" aria-labelledby="${id}"><title>${escapeHTML(title)}</title><g aria-hidden="true">${labels}</g>${marks}</svg>
<ul class="heat-scale" aria-label="色の段階"><li>0</li>${[0,1,2,3,4].map(i=>`<li><span class="swatch heat-${i}" aria-hidden="true"></span></li>`).join('')}<li>最大 ${max}${escapeHTML(unit)}（${escapeHTML(hourNote)}）</li></ul>
${dataTable(title,['日付','合計','最多の時間帯'],rows.map(r=>[r.label,r.cells.reduce((n,c)=>n+num(c),0),peak(r)]))}</figure>`;
}

/**
 * One device at a glance: up to four independent pieces of evidence (e.g. 通信・プロセス・時計・観測) as ring segments, clockwise from the top.
 * Each segment keeps its own tone because the evidence is independent; unknown is dashed, and the center shows the worst tone's icon.
 * The full reading is in the accessible name and in the card/strip text beside it, never in color alone.
 */
export function vitalGlyph(vitals,name='') {
  const n=vitals.length;if(!n)return '';
  const r=17,c=22,gap=n>1?10:0,pt=d=>{const a=(d-90)*Math.PI/180;return `${(c+r*Math.cos(a)).toFixed(2)} ${(c+r*Math.sin(a)).toFixed(2)}`;};
  const worst=vitals.reduce((w,[,t])=>TONE_RANK[tone(t)]>TONE_RANK[w]||(tone(t)==='neutral'&&w==='good')?tone(t):w,'good');
  const arcs=vitals.map(([,t],i)=>{const a=i*360/n+gap/2,b=(i+1)*360/n-gap/2;return n===1?`<circle class="ring-${tone(t)}" cx="${c}" cy="${c}" r="${r}" fill="none" stroke-width="6"></circle>`:`<path class="ring-${tone(t)}" d="M${pt(a)} A${r} ${r} 0 ${b-a>180?1:0} 1 ${pt(b)}"></path>`;}).join('');
  const label=`${name?name+' — ':''}${vitals.map(([l,,v])=>`${l}: ${v}`).join('、')}`;
  return `<svg class="vital" viewBox="0 0 44 44" role="img" aria-label="${attr(label)}"><title>${escapeHTML(label)}</title>${arcs}<text x="22" y="26.5" aria-hidden="true">${TONES[worst].icon}</text></svg>`;
}
/** Every device as a glyph in one strip, worst first, so a fleet (or the single Mac) is readable before any table. */
export function vitalStrip(items) {
  if(!items.length)return '';
  const rank=d=>Math.max(...d.vitals.map(([,t])=>TONE_RANK[tone(t)]));
  return `<ul class="vitals" aria-label="端末のバイタル">${[...items].sort((a,b)=>rank(b)-rank(a)).map(d=>`<li><a href="${attr(d.href)}" data-search-item="${attr(d.alias)}" data-search-group="端末">${vitalGlyph(d.vitals,d.alias)}<span><span class="vital-name">${escapeHTML(d.alias)}</span><span class="vital-note">${escapeHTML(d.note??'')}</span></span></a></li>`).join('')}</ul>`;
}

/**
 * Event river: every recorded action on one shared time axis, one lane per domain, so "what happened, where, and when" is a single picture.
 * Bubble area encodes the count only (no success/failure inference from free-form result codes); the tooltip lists the action codes in that slot.
 * bins: [{label}] oldest first with optional dayStart; lanes: [{label,cells:[{count,detail}]}].
 */
export function eventRiver({key,title,bins,lanes,unit='件',empty='記録はありません。'}) {
  const id=figureId(key),max=Math.max(0,...lanes.flatMap(l=>l.cells.map(c=>num(c.count))));
  if(!bins.length||!max)return `<figure class="chart"><figcaption>${escapeHTML(title)}</figcaption><p class="empty">${escapeHTML(empty)}</p></figure>`;
  const labelW=84,top=4,lane=24,w=(600-labelW)/bins.length,height=top+lanes.length*lane+18,rmax=Math.min(9,Math.max(4,w/2-1));
  const days=bins.map((b,i)=>b.dayStart?`<line class="day-line" x1="${(labelW+i*w).toFixed(1)}" y1="${top}" x2="${(labelW+i*w).toFixed(1)}" y2="${top+lanes.length*lane}"></line><text x="${(labelW+i*w+2).toFixed(1)}" y="${height-2}">${escapeHTML(b.dayStart)}</text>`:'').join('');
  const rows=lanes.map((l,y)=>{const cy=top+y*lane+lane/2;
    return `<line class="lane-line" x1="${labelW}" y1="${cy}" x2="600" y2="${cy}"></line><text class="lane-label" x="0" y="${cy+4}" aria-hidden="true">${escapeHTML(l.label)}</text>`+l.cells.map((cell,x)=>{const v=num(cell.count);if(!v)return '';const text=`${l.label} ${bins[x].label}: ${v}${unit}`,cx=labelW+x*w+w/2;
      return `<g class="mark" tabindex="0" role="img" aria-label="${attr(text)}"><title>${escapeHTML(text+(cell.detail?'\n'+cell.detail:''))}</title><rect class="hit" x="${(cx-w/2).toFixed(1)}" y="${cy-lane/2}" width="${w.toFixed(1)}" height="${lane}"></rect><circle class="mark-brand" cx="${cx.toFixed(1)}" cy="${cy}" r="${Math.max(2.5,rmax*Math.sqrt(v/max)).toFixed(1)}"></circle></g>`;}).join('');}).join('');
  const peak=l=>{const m=Math.max(...l.cells.map(c=>num(c.count)));return m?`${bins[l.cells.findIndex(c=>num(c.count)===m)].label}（${m}${unit}）`:'—';};
  return `<figure class="chart river" aria-labelledby="${id}"><figcaption id="${id}">${escapeHTML(title)}</figcaption><svg viewBox="0 0 600 ${height}" role="group" aria-labelledby="${id}"><title>${escapeHTML(title)}</title><g aria-hidden="true">${days}</g>${rows}</svg>
<p class="axis-labels"><span>円の大きさ = 件数（最大 ${max}${escapeHTML(unit)}）</span><span>${escapeHTML(bins[0].label)} 〜 ${escapeHTML(bins.at(-1).label)}</span></p>
${dataTable(title,['領域','合計','最多の時間帯'],lanes.map(l=>[l.label,l.cells.reduce((n,c)=>n+num(c.count),0),peak(l)]))}</figure>`;
}

/** Order independent sections so the one that needs a person comes first; equal tones keep their given order. Entries: [tone, html]. */
export const arrange=sections=>`<div class="flow">${sections.filter(([,html])=>html).map(([t,html],i)=>[TONE_RANK[tone(t)],i,html]).sort((a,b)=>b[0]-a[0]||a[1]-b[1]).map(x=>x[2]).join('\n')}</div>`;

/**
 * Every page gets the same structure without each author repeating it: a flat run of top-level <h2> headings becomes one card per heading,
 * with an id so the page table of contents and the command palette can reach it. Headings already inside a panel are left alone.
 * The cards sit in a .flow container: two columns on wide screens, with wide tables spanning both.
 * Content is our own escaped markup (no raw "<" in text or attributes); if the tags do not balance, the content is returned untouched.
 */
const VOID_TAGS=new Set(['input','br','hr','img','meta','link','col','wbr']);
export function sectionize(content) {
  const re=/<(\/?)([a-zA-Z][a-zA-Z0-9]*)\b[^>]*?(\/?)>/g,cuts=[];let depth=0,m;
  while((m=re.exec(content))){
    if(VOID_TAGS.has(m[2].toLowerCase())||m[3])continue;
    if(m[1]){if(--depth<0)return content;}else{if(depth===0&&m[0]==='<h2>')cuts.push(m.index);depth++;}
  }
  if(depth!==0||!cuts.length)return content;
  return content.slice(0,cuts[0])+'<div class="flow">'+cuts.map((start,i)=>{const id=`sec-${i+1}`;return `<section class="panel" id="${id}" aria-labelledby="${id}-h"><h2 id="${id}-h">${content.slice(start+4,cuts[i+1]??content.length)}</section>`;}).join('')+'</div>';
}

/** Identity of the thing this page is about (a device, a case): glyph, name, state pills and its id, before any detail. */
export function entityHeader({title,glyph='',pills=[],meta=''}) {
  return `<header class="entity">${glyph}<div><p class="entity-title">${escapeHTML(title)}</p>${pills.length?`<p class="card-pills">${pills.map(([t,txt])=>pill(t,txt)).join('')}</p>`:''}${meta?`<p class="meta">${typeof meta==='object'&&'html'in meta?meta.html:escapeHTML(meta)}</p>`:''}</div></header>`;
}
/** Sibling screens of one entity as tabs; plain links, so they work without script and keep one URL per screen. */
export function tabs(items,label='この対象の画面') {
  return `<nav class="tabs" aria-label="${attr(label)}"><ul>${items.map(i=>`<li><a href="${attr(i.href)}"${i.current?' aria-current="page"':''}>${escapeHTML(i.label)}</a></li>`).join('')}</ul></nav>`;
}
/** Related facts side by side instead of one long definition list. groups: [[title, pairs, id]]. */
export const factGroups=groups=>`<div class="groups">${groups.map(([title,pairs,id])=>panel(title,facts(pairs),{id})).join('')}</div>`;

/**
 * Many entities at once (installations, sites): one small tile per entity, worst first, so hundreds stay readable on one screen.
 * Tone is carried by fill, icon and the tile's label together; a text filter can narrow the tiles by name.
 * items: [{href,label,tone,detail}]. An item without href is drawn as a mark that leads nowhere.
 */
export function tileGrid(items,{id='',label='状態の一覧',group='接続先'}={}) {
  if(!items.length)return '';
  return `<ul class="tiles"${id?` id="${attr(id)}"`:''} aria-label="${attr(label)}">${items.map((it,i)=>[TONE_RANK[tone(it.tone)],i,it]).sort((a,b)=>b[0]-a[0]||a[1]-b[1]).map(([, ,it])=>{const t=tone(it.tone),text=`${it.label}: ${it.detail??TONES[t].label}`;
    const mark=`<span aria-hidden="true">${TONES[t].icon}</span><span class="sr">${escapeHTML(it.label)}</span>`;
    // hrefのない項目は移動先を持たない印として出す（状態は同じ色・記号・ラベルで読める）。
    return it.href?`<li><a class="tone-${t}" href="${attr(it.href)}" title="${attr(text)}" aria-label="${attr(text)}" data-search-item="${attr(it.label)}" data-search-group="${attr(group)}">${mark}</a></li>`
      :`<li><span class="tone-${t}" role="img" title="${attr(text)}" aria-label="${attr(text)}">${mark}</span></li>`;}).join('')}</ul>`;
}
/** Part-to-whole in a table cell: a thin stacked bar whose exact counts are in its label and tooltip. segments: [{label,value,tone}]. */
export function miniBar(segments,unit='台') {
  const total=segments.reduce((n,x)=>n+num(x.value),0);if(!total)return '<span class="meta">—</span>';
  const text=segments.filter(x=>num(x.value)>0).map(x=>`${x.label} ${num(x.value)}${unit}`).join('、');let x=0;
  return `<svg class="mini" viewBox="0 0 100 10" preserveAspectRatio="none" role="img" aria-label="${attr(text)}"><title>${escapeHTML(text)}</title>${segments.filter(g=>num(g.value)>0).map(g=>{const w=100*num(g.value)/total,r=`<rect class="mark-${tone(g.tone)}" x="${x.toFixed(1)}" y="0" width="${Math.max(1,w-1).toFixed(1)}" height="10" rx="2"></rect>`;x+=w;return r;}).join('')}</svg>`;
}
/**
 * Time strip: one bar from `from` to `to` with spans drawn on it (e.g. connection gaps over 30 days). spans: [{from,to,tone,label}] in epoch ms,
 * ticks: [{at,label}]. Every span is a focusable mark whose label carries the exact times, and stays at least 3 units wide so a short one is still visible.
 */
export function timeStrip({key,title,from,to,spans,ticks=[],base='good',empty='記録はありません。'}) {
  const id=figureId(key),width=600,range=num(to)-num(from);
  if(!(range>0))return `<figure class="chart"><figcaption>${escapeHTML(title)}</figcaption><p class="empty">${escapeHTML(empty)}</p></figure>`;
  const x=t=>width*Math.min(1,Math.max(0,(num(t)-num(from))/range));
  const marks=spans.map(sp=>{const left=x(sp.from),w=Math.max(3,x(sp.to)-left);
    return `<g class="mark" tabindex="0" role="img" aria-label="${attr(sp.label)}"><title>${escapeHTML(sp.label)}</title><rect class="mark-${tone(sp.tone)}" x="${Math.min(left,width-w).toFixed(1)}" y="0" width="${w.toFixed(1)}" height="24" rx="2"></rect></g>`;}).join('');
  const axis=ticks.map(t=>`<line class="grid-line" x1="${x(t.at).toFixed(1)}" y1="26" x2="${x(t.at).toFixed(1)}" y2="31"></line><text x="${x(t.at).toFixed(1)}" y="44" text-anchor="${x(t.at)>width-24?'end':x(t.at)<24?'start':'middle'}">${escapeHTML(t.label)}</text>`).join('');
  return `<figure class="chart strip" aria-labelledby="${id}"><figcaption id="${id}">${escapeHTML(title)}</figcaption><svg viewBox="0 0 ${width} 48" role="group" aria-labelledby="${id}"><title>${escapeHTML(title)}</title><rect class="mark-${tone(base)}" x="0" y="6" width="${width}" height="12" rx="3" opacity=".3"></rect>${marks}${axis}</svg></figure>`;
}
