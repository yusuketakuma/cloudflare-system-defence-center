import { HttpError } from '../src/security.js';
import { uuid } from './crypto.js';

export const TENANT_PERMISSIONS=Object.freeze(['fleet.read','fleet.manage','inventory.read','inventory.manage','audit.read','export.read','notification.send','support.read','support.operate','lifecycle.manage']);
const readOnly=new Set(['fleet.read','inventory.read','audit.read','export.read','support.read']);
const support=new Set([...readOnly,'support.operate']);
/** その権限を使える顧客側の役割。認可と発行の両方がこの対応に従う。 */
export const permissionRoles=permission=>['tenant_admin',...(support.has(permission)?['support_operator']:[]),...(readOnly.has(permission)?['auditor']:[])];
const id=value=>typeof value==='string'&&/^[a-z0-9][a-z0-9_-]{0,63}$/.test(value);
const epoch=value=>typeof value==='string'&&/^[A-Za-z0-9][A-Za-z0-9:_-]{0,127}$/.test(value);
const now='(unixepoch()*1000)';
const deny=()=>{throw new HttpError(403,'SCOPE_DENIED');};
function scope(s) {
  if(!s||!id(s.tenant)||!id(s.installation)||typeof s.environment!=='string'||!/^[a-z0-9_-]{1,32}$/.test(s.environment))deny();
}
function identity(value) {
  if(!value||typeof value.issuer!=='string'||value.issuer.length>512||typeof value.subject!=='string'||!value.subject||value.subject.length>256||
    !Number.isSafeInteger(value.expiresAt)||value.expiresAt<=0)deny();
}

// The external epoch survives database restore. An initialized realm never falls back to legacy self.
export function tenantRealmGuard(env,s,{lifecycle=false}={}) {
  scope(s);
  const configured=env.REALM_EPOCH!==undefined&&env.REALM_EPOCH!==null;
  if(!configured&&s.tenant==='self'&&env.CUSTOMER_ENABLED!=='true')return {
    sql:'EXISTS(SELECT 1 FROM realm_settings WHERE realm_id=1 AND initialized=0 AND realm_epoch IS NULL)',args:[],legacySelf:true,
  };
  if(!epoch(env.REALM_EPOCH)||s.tenant!=='self'&&env.CUSTOMER_ENABLED!=='true')deny();
  let sql='EXISTS(SELECT 1 FROM realm_settings WHERE realm_id=1 AND initialized=1 AND quarantine=0 AND realm_epoch=?)';
  const args=[env.REALM_EPOCH];
  if(s.tenant!=='self') {
    sql+=lifecycle?` AND EXISTS(SELECT 1 FROM tenant_contracts WHERE tenant_id=? AND state IN ('active','stopping','revoked','retention'))`:
      ` AND EXISTS(SELECT 1 FROM tenant_contracts WHERE tenant_id=? AND state='active' AND consented_at<=${now} AND consent_expires_at>${now})`;
    args.push(s.tenant);
  }
  return {sql,args,legacySelf:false};
}

/** Only pass a JWT identity after its signature, fixed issuer/audience and token times were verified. */
/**
 * 読んだ端末をcommit時に再検査するguard。読んだ端末がすべて同じpermissionで今も読めることを要求する。
 * 0台のときは、scope内のinstallation grantかdevice grantが今もあることだけを見る。
 */
export function adminReadGuard(env,s,verifiedIdentity,permission,deviceIds) {
  const base=adminScopeGuard(env,s,verifiedIdentity,{permission,deviceScopeAny:true});
  if(!deviceIds.length)return base;
  const rows=adminScopeGuard(env,s,verifiedIdentity,{permission,resourceAlias:'d'});
  return {sql:`(${base.sql}) AND (SELECT COUNT(*) FROM devices d WHERE d.tenant_id=? AND d.device_id IN (SELECT value FROM json_each(?)) AND (${rows.sql}))=?`,
    args:[...base.args,s.tenant,JSON.stringify(deviceIds),...rows.args,deviceIds.length]};
}
export function adminScopeGuard(env,s,verifiedIdentity,{permission='fleet.read',device=null,resourceAlias=null,deviceScopeAny=false}={}) {
  identity(verifiedIdentity);scope(s);
  if(!TENANT_PERMISSIONS.includes(permission)||device!==null&&!uuid(device)||resourceAlias!==null&&!['d','device','devices'].includes(resourceAlias)||(deviceScopeAny&&(device!==null||resourceAlias!==null)))deny();
  const realm=tenantRealmGuard(env,s,{lifecycle:permission==='lifecycle.manage'});
  let sql=`(${realm.sql}) AND ?>${now} AND EXISTS(SELECT 1 FROM installations WHERE tenant_id=? AND installation_id=? AND environment=?)`;
  const args=[...realm.args,verifiedIdentity.expiresAt,s.tenant,s.installation,s.environment];
  if(resourceAlias) {
    sql+=` AND ${resourceAlias}.tenant_id=? AND ${resourceAlias}.installation_id=? AND ${resourceAlias}.environment=?`;
    args.push(s.tenant,s.installation,s.environment);
  }
  if(device!==null) {
    sql+=` AND EXISTS(SELECT 1 FROM devices WHERE tenant_id=? AND device_id=? AND installation_id=? AND environment=?)`;
    args.push(s.tenant,device,s.installation,s.environment);
    if(resourceAlias){sql+=` AND ${resourceAlias}.device_id=?`;args.push(device);}
  }
  const roles=permissionRoles(permission);
  const target=resourceAlias?`${resourceAlias}.device_id`:device!==null?'?':null;
  // deviceScopeAny: 「このscope内の既存deviceへのdevice-scope grant」も許す
  // (可視device0台の閲覧でもmembership/grant失効をcommit時に再検査するための閲覧監査用)。
  const specific=deviceScopeAny?"(g.scope_kind='installation' OR g.scope_kind='device' AND EXISTS(SELECT 1 FROM devices dg WHERE dg.tenant_id=? AND dg.device_id=g.device_id AND dg.installation_id=? AND dg.environment=?))":target?`(g.scope_kind='installation' OR g.scope_kind='device' AND g.device_id=${target})`:"g.scope_kind='installation'";
  sql+=` AND (EXISTS(SELECT 1 FROM admin_memberships m WHERE m.tenant_id=? AND m.issuer=? AND m.subject=? AND m.active=1 AND m.role='operator_owner' AND m.tenant_id='self')
    OR EXISTS(SELECT 1 FROM admin_memberships m JOIN tenant_contracts c ON c.tenant_id=m.tenant_id
      JOIN admin_scope_grants g ON g.tenant_id=m.tenant_id AND g.issuer=m.issuer AND g.subject=m.subject
      WHERE m.tenant_id=? AND m.issuer=? AND m.subject=? AND m.active=1 AND m.role IN (${roles.map(()=>'?').join(',')})
      AND g.installation_id=? AND g.environment=? AND g.permission=? AND g.policy_epoch=c.policy_epoch AND g.realm_epoch=?
      AND g.revoked_at IS NULL AND g.not_before<=${now} AND g.expires_at>${now} AND ${specific}))`;
  args.push(s.tenant,verifiedIdentity.issuer,verifiedIdentity.subject,s.tenant,verifiedIdentity.issuer,verifiedIdentity.subject,...roles,
    s.installation,s.environment,permission,env.REALM_EPOCH??null,...(deviceScopeAny?[s.tenant,s.installation,s.environment]:[]),...(!resourceAlias&&!deviceScopeAny&&device!==null?[device]:[]));
  return {sql,args};
}

/**
 * Global read of operating health across every customer (ADR-0017): the self operator_owner plus a current, revocable
 * 'fleet.health.read' grant held in the self tenant, bound to the self contract's policy epoch and the realm epoch.
 * It never implies fleet.read: device identities, inventory, audit and every write stay behind the per-tenant guard.
 */
export function fleetHealthGuard(env,verifiedIdentity) {
  identity(verifiedIdentity);
  if(!epoch(env.REALM_EPOCH)||env.CUSTOMER_ENABLED!=='true'||typeof env.ENVIRONMENT!=='string'||!/^[a-z0-9_-]{1,32}$/.test(env.ENVIRONMENT))deny();
  return {sql:`EXISTS(SELECT 1 FROM realm_settings WHERE realm_id=1 AND initialized=1 AND quarantine=0 AND realm_epoch=?) AND ?>${now}
    AND EXISTS(SELECT 1 FROM admin_memberships m WHERE m.tenant_id='self' AND m.issuer=? AND m.subject=? AND m.active=1 AND m.role='operator_owner')
    AND EXISTS(SELECT 1 FROM admin_scope_grants g JOIN tenant_contracts c ON c.tenant_id=g.tenant_id
      WHERE g.tenant_id='self' AND g.issuer=? AND g.subject=? AND g.environment=? AND g.permission='fleet.health.read' AND g.scope_kind='installation'
      AND g.policy_epoch=c.policy_epoch AND g.realm_epoch=? AND g.revoked_at IS NULL AND g.not_before<=${now} AND g.expires_at>${now})`,
    args:[env.REALM_EPOCH,verifiedIdentity.expiresAt,verifiedIdentity.issuer,verifiedIdentity.subject,verifiedIdentity.issuer,verifiedIdentity.subject,env.ENVIRONMENT,env.REALM_EPOCH]};
}

export async function lookupMembership(db,s,verifiedIdentity,env,options={}) {
  const guard=adminScopeGuard(env,s,verifiedIdentity,options),alias=options.resourceAlias;
  const from=alias?` JOIN devices ${alias} ON ${alias}.tenant_id=m.tenant_id` : '';
  const row=await db.prepare(`SELECT m.role FROM admin_memberships m${from} WHERE m.tenant_id=? AND m.issuer=? AND m.subject=? AND (${guard.sql}) LIMIT 1`)
    .bind(s.tenant,verifiedIdentity.issuer,verifiedIdentity.subject,...guard.args).first();
  if(!row)deny();
  return row.role;
}

/** Resolve an authenticated credential identifier before using a caller's tenant or installation.
 *  設計判断: tenantルーティング解決のため署名検証より先にdevice/keyの存在を照合する。
 *  このため (device_id,key_id) 不在→403、存在+署名不正→401 の存在オラクルは意図的に許容する。
 *  (UUID探索は現実的でなく、tenant解決を認証後に遅らせる設計変更の方が影響が大きい。) */
export async function resolveDeviceScope(db,credential,env) {
  if(!credential||!uuid(credential.device_id)||!uuid(credential.key_id))deny();
  const rows=(await db.prepare(`SELECT d.tenant_id,d.installation_id,d.environment,d.device_id,c.realm_epoch
    FROM devices d JOIN device_credentials c ON c.tenant_id=d.tenant_id AND c.device_id=d.device_id
    WHERE d.device_id=? AND c.key_id=? AND d.state IN ('pending','active') AND c.status IN ('pending','prepared','active','retiring')
    AND (c.expires_at IS NULL OR c.expires_at>${now})
    AND (SELECT COUNT(DISTINCT tenant_id) FROM devices WHERE device_id=?)=1`).bind(credential.device_id,credential.key_id,credential.device_id).all()).results;
  if(rows.length!==1)deny();
  const row=rows[0],s={tenant:row.tenant_id,installation:row.installation_id,environment:row.environment,device:row.device_id};
  const guard=tenantRealmGuard(env,s);
  if(!guard.legacySelf&&row.realm_epoch!==env.REALM_EPOCH)deny();
  if(!await db.prepare(`SELECT 1 AS permitted WHERE ${guard.sql}`).bind(...guard.args).first())deny();
  return s;
}

export function credentialRealmGuard(env,s,{alias='c'}={}) {
  if(!['c','credential','device_credentials'].includes(alias))deny();
  const guard=tenantRealmGuard(env,s);
  return guard.legacySelf?{sql:guard.sql,args:guard.args}:{sql:`(${guard.sql}) AND ${alias}.realm_epoch=?`,args:[...guard.args,env.REALM_EPOCH]};
}
