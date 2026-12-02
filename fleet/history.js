// 端末の状態変化の履歴。接続の途切れ（contact_gaps）と、heartbeatが報告した状態の変化（heartbeat_transitions）を読む。
// 途切れは「受理と受理の間が ONLINE_MS を超えた区間」で、開始・終了ともサーバー時刻。進行中の途切れは保存せず、
// devices.last_contact_at から求める。

export const ONLINE_MS=900000;
export const HISTORY_DAYS=30;
const DAY=86400000;
/** 進行中の途切れ: 有効な端末で、最後の受理から ONLINE_MS を超えて何も届いていない。row は state と last_contact_at を持つ。 */
export const ongoingGap=(row,now)=>row.state==='active'&&typeof row.last_contact_at==='number'&&now-row.last_contact_at>ONLINE_MS;

/** heartbeat受理と同じcommitに入れる書込み。devicesのUPDATEより前に置き、更新前の last_contact_at を読む。 */
export const contactGapWrite=(tenant,device,sequence)=>[`INSERT INTO contact_gaps(tenant_id,device_id,gap_id,started_at,ended_at)
  SELECT tenant_id,device_id,?,last_contact_at,$TIME FROM devices WHERE tenant_id=? AND device_id=? AND highest_sequence<? AND last_contact_at IS NOT NULL
  AND $TIME-last_contact_at>${ONLINE_MS} AND $COMMIT ON CONFLICT(tenant_id,device_id,started_at) DO NOTHING`,[crypto.randomUUID(),tenant,device,sequence]];

const FIELDS=[['runtime','mcs_process','プロセス'],['installed','mcs_commit','配備版'],['runtime','loaded_commit','実行版'],['runtime','mode','モード'],
  ['installed','python_version','Python'],['installed','macos_version','macOS'],[null,'clock_status','時計']];
const parse=text=>{try{const v=JSON.parse(text);return v&&typeof v==='object'?v:null;}catch{return null;}};
const pick=(state,[group,key])=>(group?state?.[group]:state)?.[key]??null;

/**
 * repoは呼び出し側のguardを含むrepository。戻り値は新しい順のevents（gap / change）と、表示期間の集計。
 * changeは直前の記録との差分だけを持ち、期間内で最初の記録は比較対象がないので first:true になる。
 */
export async function historyView(s,repo,device,row,now) {
  const from=Math.max(now-HISTORY_DAYS*DAY,row.created_at??0);
  const gaps=await repo.rows(s.tenant,'SELECT started_at,ended_at FROM contact_gaps WHERE tenant_id=? AND device_id=? AND ended_at>? ORDER BY ended_at DESC LIMIT 200',[device,from]);
  const stored=await repo.rows(s.tenant,'SELECT received_at,summary FROM heartbeat_transitions WHERE tenant_id=? AND device_id=? ORDER BY received_at DESC,transition_id DESC LIMIT 101',[device]);
  const events=gaps.map(g=>({kind:'gap',at:g.ended_at,from:Math.max(g.started_at,from),to:g.ended_at,started_at:g.started_at,open:false}));
  if(ongoingGap(row,now))
    events.push({kind:'gap',at:now,from:Math.max(row.last_contact_at,from),to:now,started_at:row.last_contact_at,open:true});
  const states=stored.map(t=>({at:t.received_at,state:parse(t.summary)}));
  for(let i=0;i<Math.min(states.length,100);i++) {
    const current=states[i],previous=states[i+1];
    if(!previous){events.push({kind:'change',at:current.at,first:true,changes:[]});continue;}
    const changes=FIELDS.map(f=>({label:f[2],field:f[1],from:pick(previous.state,f),to:pick(current.state,f)})).filter(c=>c.from!==c.to);
    if(changes.length)events.push({kind:'change',at:current.at,first:false,changes});
  }
  events.sort((a,b)=>b.at-a.at);
  const spans=events.filter(e=>e.kind==='gap'),down=spans.reduce((n,g)=>n+(g.to-g.from),0),period=Math.max(1,now-from);
  return {from,to:now,events,gaps:spans,gapCount:spans.length,downMs:down,longestMs:spans.reduce((m,g)=>Math.max(m,g.to-g.from),0),
    availability:Math.max(0,1-down/period),truncated:gaps.length===200||stored.length===101};
}

/** 保持: heartbeat由来の記録と同じ日数で消す。mode 'purge' は顧客データの破棄時。 */
export const historyRetentionWrites=(tenant,cutoffSql=null)=>cutoffSql
  ?[[`DELETE FROM contact_gaps WHERE tenant_id=? AND ended_at<${cutoffSql} AND $COMMIT`,[tenant,tenant]]]
  :[['DELETE FROM contact_gaps WHERE tenant_id=? AND $COMMIT',[tenant]]];
