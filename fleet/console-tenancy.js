import { HttpError } from '../src/security.js';
import { permissionRoles, TENANT_PERMISSIONS } from './tenancy.js';
import { TENANCY_CONSENT_TEXT, TENANCY_MEMBER_ROLES, TENANCY_STOP_PERMISSIONS } from './tenancy-admin.js';
import { escapeHTML, facts, panel, pill, table } from './console-ui.js';
import { codeCell, hidden, jst } from './console-format.js';

// 運営側テナント管理の画面。self operator_ownerだけが開ける。変更は data-tenancy フォームから /admin/v1/tenancy/ へ送る。
export const TENANCY_PATH=/^\/tenancy(?:\/([a-z0-9][a-z0-9_-]{0,63}))?$/;
const CONTRACT={draft:['neutral','下書き'],active:['good','有効'],stopping:['warning','停止中'],retention:['warning','保持期間'],revoked:['critical','失効'],deleted:['neutral','削除済み']};
const contractPill=state=>({html:pill(...(CONTRACT[state]??['neutral',state??'未登録'])),sort:state??''});
const time=ms=>({text:typeof ms==='number'?jst(ms):'—',sort:ms??0});
const input=(name,label,{max=64,type='text',extra='',required=true}={})=>
  `<label>${label} <input name="${name}"${type==='number'?` type="number" ${extra}`:` maxlength="${max}"`}${required?' required':''} autocomplete="off"></label>`;
const select=(name,label,options)=>`<label>${label} <select name="${name}">${options.map(([value,text=value])=>`<option value="${escapeHTML(value)}">${escapeHTML(text)}</option>`).join('')}</select></label>`;
const form=(route,inputs,label,danger=false)=>`<form data-api="/admin/v1/tenancy/${route}" data-tenancy="true">${hidden('request_id',crypto.randomUUID())}${inputs}<button type="submit"${danger?' class="danger"':''}>${label}</button></form>`;
const ttlInput=input('ttl_days','有効日数（1〜365）',{type:'number',extra:'min="1" max="365" value="30"'});

async function listContent(rows,{environment,issuer}) {
  const tenants=await rows(`SELECT t.tenant_id,c.state,c.consent_expires_at,
    (SELECT COUNT(*) FROM installations i WHERE i.tenant_id=t.tenant_id) AS installations,
    (SELECT COUNT(*) FROM admin_memberships m WHERE m.tenant_id=t.tenant_id AND m.active=1) AS members,
    (SELECT COUNT(*) FROM admin_scope_grants g WHERE g.tenant_id=t.tenant_id AND g.revoked_at IS NULL AND g.expires_at>(unixepoch()*1000)) AS grants
    FROM tenants t LEFT JOIN tenant_contracts c ON c.tenant_id=t.tenant_id WHERE t.tenant_id!='self' ORDER BY t.tenant_id LIMIT 200`);
  return panel('テナント一覧',table({caption:`テナント（${tenants.length}件${tenants.length===200?'・上限':''}）`,id:'tenant-list',sortable:true,
    columns:[{label:'テナント'},{label:'契約'},{label:'同意期限'},{label:'設置先',num:true},{label:'担当者',num:true},{label:'有効な権限',num:true}],
    rows:tenants.map(t=>[{html:`<a href="/tenancy/${escapeHTML(t.tenant_id)}"><code>${escapeHTML(t.tenant_id)}</code></a>`,sort:t.tenant_id},contractPill(t.state),time(t.consent_expires_at),t.installations,t.members,t.grants]),
    empty:'テナントはまだありません。'}),{id:'tenants',icon:'tenants'})
    +panel('テナントを登録',form('tenants',input('tenant_id','テナントID')+input('installation_id','設置先ID')+hidden('environment',environment)+input('display_name','表示名',{max:200})+hidden('admin_issuer',issuer)+input('admin_subject','管理者のsubject',{max:256})
      +input('permissions',`管理者の権限（カンマ区切り、${TENANCY_STOP_PERMISSIONS.join(' と ')} は必須: ${TENANT_PERMISSIONS.map(escapeHTML).join(', ')}）`,{max:512})+ttlInput,'登録する'),
    {id:'onboard',icon:'enroll',description:'設置先・下書きの契約・管理者・権限をまとめて作成します。端末を接続するには、別途 request_limits の設定が必要です。'});
}

// 下書きだけをここで動かす。有効な契約の停止は顧客側の正式な停止手続きで行う。
function lifecycleForms(contract,tenant) {
  const own=hidden('tenant_id',tenant);
  if(contract.state!=='draft')return `<p class="empty">${contract.state==='active'?'停止は、顧客の管理者による停止手続き（/admin/v1/tenant/stop）で行います。':'この状態から変更できる操作はありません。'}</p>`;
  return form('contracts/lifecycle',hidden('target','active')+own+TENANCY_CONSENT_TEXT.map(k=>input(k,k==='return_delete_ref'?`${k}（英数字と : _ - のみ）`:k,{max:k==='return_delete_ref'?128:1024})).join('')
    +input('consented_at','同意日時（UNIXミリ秒）',{type:'number',extra:'min="0"'})+input('consent_expires_at','同意期限（UNIXミリ秒）',{type:'number',extra:'min="0"'})
    +input('monthly_cost_limit_minor','月額上限（通貨の最小単位）',{type:'number',extra:'min="0"'})+select('currency','通貨',[['JPY'],['USD']]),'契約を有効にする')+`<p class="meta">有効にするには、${TENANCY_STOP_PERMISSIONS.join(' と ')} を持つ有効な tenant_admin が必要です。</p>`
    +form('contracts/lifecycle',hidden('target','revoked')+own,'下書きを破棄する',true);
}

async function detailContent(rows,tenant,{environment,issuer},now) {
  if(tenant==='self'||!(await rows('SELECT tenant_id FROM tenants WHERE tenant_id=?',[tenant])).length)throw new HttpError(404,'NOT_FOUND');
  const [[contract],installations,members,grants]=await Promise.all([
    rows('SELECT * FROM tenant_contracts WHERE tenant_id=?',[tenant]),
    rows('SELECT installation_id,environment,display_name FROM installations WHERE tenant_id=? ORDER BY installation_id',[tenant]),
    rows('SELECT issuer,subject,role,active FROM admin_memberships WHERE tenant_id=? ORDER BY subject,issuer',[tenant]),
    rows('SELECT grant_id,issuer,subject,installation_id,environment,permission,expires_at,revoked_at FROM admin_scope_grants WHERE tenant_id=? ORDER BY created_at DESC LIMIT 100',[tenant])]);
  const open=['draft','active'].includes(contract?.state),own=hidden('tenant_id',tenant),person=hidden('issuer',issuer)+input('subject','subject',{max:256});
  const grantState=g=>g.revoked_at?pill('neutral','失効'):g.expires_at<=now?pill('neutral','期限切れ'):pill('good','有効');
  const memberRows=members.map(m=>[m.subject,m.issuer,m.role,{html:m.active?pill('good','有効'):pill('neutral','失効'),sort:m.active},
    {html:m.active?form('members',own+hidden('issuer',m.issuer)+hidden('subject',m.subject)+hidden('action','revoke'),'失効する',true):'',sort:0}]);
  const grantRows=grants.map(g=>[g.permission,g.subject,`${g.installation_id} / ${g.environment}`,{html:grantState(g),sort:g.revoked_at?0:1},time(g.expires_at),
    {html:g.revoked_at||g.expires_at<=now?'':form('grants/revoke',own+hidden('grant_id',g.grant_id),'失効する',true),sort:0}]);
  return `<p><a href="/tenancy">テナント一覧へ戻る</a></p>`
    +panel('契約',contract?facts([['状態',contractPill(contract.state)],['同意の版',contract.consent_revision??'—'],['同意の範囲',contract.consent_scope??'—'],['同意日時',time(contract.consented_at).text],['同意期限',time(contract.consent_expires_at).text],
      ['月額上限',contract.monthly_cost_limit_minor==null?'—':`${contract.monthly_cost_limit_minor} ${contract.currency??''}`],['policy_epoch',contract.policy_epoch],['停止日時',time(contract.stopped_at).text],['失効日時',time(contract.revoked_at).text],['保持期限',time(contract.retention_until).text]]):'<p class="empty">契約の記録はありません。</p>',{id:'contract',icon:'shield'})
    +(contract?panel('契約の変更',lifecycleForms(contract,tenant),{id:'lifecycle',icon:'flag'}):'')
    +panel('設置先',table({caption:`設置先（${installations.length}件）`,columns:[{label:'設置先ID'},{label:'環境'},{label:'表示名'}],rows:installations.map(i=>[codeCell(i.installation_id),i.environment,i.display_name]),empty:'設置先はありません。'}),{id:'installations',icon:'devices'})
    +panel('担当者',table({caption:`担当者（${members.length}件）`,columns:[{label:'subject'},{label:'issuer'},{label:'役割'},{label:'状態'},{label:'操作'}],rows:memberRows,empty:'担当者はいません。'})
      +(open?`<h3>役割を付与・変更</h3><p class="meta">役割を変えると、その人の権限はすべて失効します。</p>`+form('members',own+hidden('action','grant')+person+select('role','役割',TENANCY_MEMBER_ROLES.map(r=>[r])),'付与する'):''),{id:'members',icon:'tenants'})
    +panel('権限',table({caption:`権限（${grants.length}件${grants.length===100?'・新しい100件':''}）`,columns:[{label:'権限'},{label:'subject'},{label:'設置先'},{label:'状態'},{label:'期限'},{label:'操作'}],rows:grantRows,empty:'権限はありません。'})
      +(open?installations.filter(i=>i.environment===environment):[]).map(i=>`<h3>${escapeHTML(i.installation_id)} へ発行</h3>`+form('grants',own+hidden('installation_id',i.installation_id)+person
        +select('permission','権限',TENANT_PERMISSIONS.map(p=>[p,`${p}（${permissionRoles(p).join('・')}）`]))+ttlInput,'発行する')).join(''),{id:'grants',icon:'flag'});
}

/** 一覧または1テナントの詳細。閲覧の認可と監査は呼び出し側が先に済ませる。 */
export async function tenancyContent(db,tenant,env,now) {
  const context={environment:env.ENVIRONMENT,issuer:env.ACCESS_ISSUER};
  const rows=async(sql,args=[])=>(await db.prepare(sql).bind(...args).all()).results??[];
  return tenant?{title:`テナント ${tenant}`,content:await detailContent(rows,tenant,context,now)}:{title:'テナント管理',content:await listContent(rows,context)};
}
