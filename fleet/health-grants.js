// 全顧客の稼働を読むgrant（fleet.health.read、ADR-0017）の発行・失効と、自分のgrantの一覧。
// 自社Consoleの operator_owner が、自分自身に期限付きで発行する。他の担当者へは発行しない。
// 呼び出し側（自社Console）がAccess・CSRF・operator_ownerを確かめ、同じguardをcommitで再検査する。

import { HttpError, exactFields } from '../src/security.js';
import { uuid } from './crypto.js';

const HOUR=3600000;
/** 発行できる期間。formの値 → [表示, ms]。最長30日。 */
export const HEALTH_GRANT_DURATIONS=Object.freeze({'8h':['8時間',8*HOUR],'24h':['24時間',24*HOUR],'7d':['7日',168*HOUR],'30d':['30日',720*HOUR]});
const OWN="tenant_id=? AND issuer=? AND subject=? AND environment=? AND permission='fleet.health.read'";
const own=(s,admin)=>[admin.issuer,admin.subject,s.environment];
const epoch=value=>typeof value==='string'&&/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/.test(value);
const available=(env,s)=>s.tenant==='self'&&env.CUSTOMER_ENABLED==='true';

/**
 * 発行の前提（realmが初期化済み・隔離中でなくepochが一致、policy epochの基準になる自社契約の行がある）と、
 * 自分の現在のgrant・直近の履歴。repoは呼び出し側のguardを含むrepository。
 */
export async function healthGrantView(env,s,repo,admin,now) {
  if(!available(env,s))throw new HttpError(403,'SCOPE_DENIED');
  const ready=await repo.one(s.tenant,`SELECT (SELECT policy_epoch FROM tenant_contracts WHERE tenant_id=?) AS policy,
    EXISTS(SELECT 1 FROM realm_settings WHERE realm_id=1 AND initialized=1 AND quarantine=0 AND realm_epoch=?) AS realm`,[env.REALM_EPOCH??null]);
  const grants=await repo.rows(s.tenant,`SELECT grant_id,policy_epoch,realm_epoch,not_before,expires_at,revoked_at,created_at FROM admin_scope_grants WHERE ${OWN} ORDER BY created_at DESC,grant_id LIMIT 20`,own(s,admin));
  // stale: policy epochかrealm epochが変わり、期限内でも通らなくなったgrant。
  const state=g=>g.revoked_at!==null?'revoked':g.expires_at<=now?'expired':g.policy_epoch!==ready?.policy||g.realm_epoch!==env.REALM_EPOCH?'stale':g.not_before>now?'scheduled':'active';
  const history=grants.map(g=>({grant_id:g.grant_id,not_before:g.not_before,expires_at:g.expires_at,revoked_at:g.revoked_at,state:state(g)}));
  return {ready:{contract:ready?.policy!=null,realm:Boolean(ready?.realm)},current:history.find(g=>g.state==='active')??null,history};
}

export async function healthGrantMutation(path,b,env,s,repo,admin,id,now) {
  if(!available(env,s)||!epoch(env.REALM_EPOCH))throw new HttpError(403,'SCOPE_DENIED');
  if(path==='/admin/v1/access/health-grants') {
    exactFields(b,['duration']);
    if(!Object.hasOwn(HEALTH_GRANT_DURATIONS,b.duration))throw new HttpError(400,'INVALID_FIELDS');
    const grant=crypto.randomUUID(),ms=HEALTH_GRANT_DURATIONS[b.duration][1];
    await repo.commit(s.tenant,id,now,'granted',`EXISTS(SELECT 1 FROM tenant_contracts WHERE tenant_id=?) AND EXISTS(SELECT 1 FROM installations WHERE tenant_id=? AND installation_id=? AND environment=?)
      AND EXISTS(SELECT 1 FROM realm_settings WHERE realm_id=1 AND initialized=1 AND quarantine=0 AND realm_epoch=?)`,[s.tenant,s.tenant,s.installation,s.environment,env.REALM_EPOCH],[
      // 発行は置き換え: 自分の有効なgrantを失効してから、新しい1行を入れる。
      [`UPDATE admin_scope_grants SET revoked_at=$TIME WHERE ${OWN} AND revoked_at IS NULL AND expires_at>$TIME AND $COMMIT`,[s.tenant,...own(s,admin)]],
      [`INSERT INTO admin_scope_grants(tenant_id,grant_id,issuer,subject,installation_id,environment,scope_kind,device_id,permission,policy_epoch,realm_epoch,not_before,expires_at,revoked_at,created_at)
        SELECT ?,?,?,?,?,?,'installation',NULL,'fleet.health.read',(SELECT policy_epoch FROM tenant_contracts WHERE tenant_id=?),?,$TIME,$TIME+?,NULL,$TIME WHERE $COMMIT`,
        [s.tenant,grant,admin.issuer,admin.subject,s.installation,s.environment,s.tenant,env.REALM_EPOCH,ms]],
    ],{admin,audit:{action:'FLEET_HEALTH_GRANTED',resource:grant}});
    return {status:201,data:{code:'granted',grant_id:grant,expires_at:repo.acceptedAt+ms}};
  }
  if(path==='/admin/v1/access/health-grants/revoke') {
    exactFields(b,['grant_id']);
    if(!uuid(b.grant_id))throw new HttpError(400,'INVALID_FIELDS');
    await repo.commit(s.tenant,id,now,'revoked',`EXISTS(SELECT 1 FROM admin_scope_grants WHERE ${OWN} AND grant_id=? AND revoked_at IS NULL)`,[s.tenant,...own(s,admin),b.grant_id],[
      [`UPDATE admin_scope_grants SET revoked_at=$TIME WHERE ${OWN} AND grant_id=? AND revoked_at IS NULL AND $COMMIT`,[s.tenant,...own(s,admin),b.grant_id]],
    ],{admin,audit:{action:'FLEET_HEALTH_GRANT_REVOKED',resource:b.grant_id}});
    return {status:200,data:{code:'revoked'}};
  }
  throw new HttpError(400,'UNKNOWN_ROUTE');
}
