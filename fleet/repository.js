import { HttpError } from '../src/security.js';

export class FleetRepository {
  constructor(db,clock=()=>Date.now(),{tenant='self',globalLimits=false}={}) { this.db=db; this.now=clock;this.scopeTenant=tenant;this.globalLimits=globalLimits; }
  tenant(tenant) { if(tenant!==this.scopeTenant||typeof tenant!=='string'||!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(tenant)) throw new HttpError(403,'SCOPE_DENIED'); }
  stmt(tenant,sql,args=[]) { this.tenant(tenant); return this.db.prepare(sql).bind(tenant,...args); }
  async one(tenant,sql,args=[]) { return this.stmt(tenant,sql,args).first(); }
  async rows(tenant,sql,args=[]) { return (await this.stmt(tenant,sql,args).all()).results; }
  credential(tenant,device,key) {
    return this.one(tenant,`SELECT c.*,d.state AS device_state,d.policy_epoch FROM device_credentials c JOIN devices d
      ON d.tenant_id=c.tenant_id AND d.device_id=c.device_id WHERE c.tenant_id=? AND c.device_id=? AND c.key_id=?`,[device,key]);
  }
  device(tenant,id) { return this.one(tenant,'SELECT * FROM devices WHERE tenant_id=? AND device_id=?',[id]); }
  enrollment(tenant,id) { return this.one(tenant,'SELECT * FROM enrollments WHERE tenant_id=? AND enrollment_id=?',[id]); }
  membership(tenant,identity) { return this.one(tenant,"SELECT role FROM admin_memberships WHERE tenant_id=? AND issuer=? AND subject=? AND active=1 AND role='operator_owner'",[identity.issuer,identity.subject]); }
  async commit(tenant,id,now,code,guard,args,writes,{auth,admin,audit,metered=false,globalOnly=false}={}) {
    this.tenant(tenant);
    const exists='EXISTS(SELECT 1 FROM request_commits WHERE tenant_id=? AND request_id=?)';
    const accepted='(SELECT created_at FROM request_commits WHERE tenant_id=? AND request_id=?)';
    const prepare=(sql,args=[])=>{
      let index=0;const bindings=[];
      const expanded=sql.replace(/\?|\$COMMIT|\$TIME|\$NOW/g,token=>{
        if(token==='?'){bindings.push(args[index++]);return '?';}
        if(token==='$NOW')return '(unixepoch()*1000)';
        bindings.push(tenant,id);return token==='$TIME'?accepted:exists;
      });
      if(index!==args.length)throw new Error('SQL_BINDING_MISMATCH');
      return this.db.prepare(expanded).bind(...bindings);
    };
    let authorization='1=1',authArgs=[];
    if(auth){
      // auth.allowed未設定の経路はここで明示的に止める(SQLへの'undefined'混入ではなくfail-closedの明確な障害)。
      if(!auth.allowed)throw new HttpError(503,'AUTH_GUARD_MISSING');
      authorization=`EXISTS(SELECT 1 FROM devices d JOIN device_credentials c ON d.tenant_id=c.tenant_id AND d.device_id=c.device_id
        WHERE d.tenant_id=? AND d.device_id=? AND c.key_id=? AND d.policy_epoch=? AND c.ciphertext=? AND ${auth.allowed}
        AND (${auth.realmGuard?.sql??'1=1'}) AND (c.expires_at IS NULL OR c.expires_at>$NOW)) AND ABS($NOW-?)<=300000
        AND NOT EXISTS(SELECT 1 FROM nonces WHERE tenant_id=? AND device_id=? AND nonce=? AND expires_at>$NOW AND request_hash!=?)`;
      authArgs=[tenant,auth.device,auth.key,auth.epoch,auth.credential.ciphertext,...(auth.allowedArgs??[]),...(auth.realmGuard?.args??[]),auth.signedAt,tenant,auth.device,auth.nonce,auth.requestHash];
    }else if(admin){
      authorization=admin.guard?`(${admin.guard.sql}) AND ?>$NOW`:"EXISTS(SELECT 1 FROM admin_memberships WHERE tenant_id=? AND issuer=? AND subject=? AND active=1 AND role='operator_owner') AND ?>$NOW";
      authArgs=admin.guard?[...admin.guard.args,admin.expiresAt]:[tenant,admin.issuer,admin.subject,admin.expiresAt];
      if(admin.csrfExpiresAt!==undefined){authorization+=' AND ?>$NOW';authArgs.push(admin.csrfExpiresAt);}
    }
    const day="date($NOW/1000,'unixepoch')",month="strftime('%Y-%m',$NOW/1000,'unixepoch')";
    const quotaArgs=metered?[tenant,...(auth?[auth.device]:[])]:[];
    const globalMetered=(metered||globalOnly)&&this.globalLimits;
    const quota=(metered?`EXISTS(SELECT 1 FROM request_limits l WHERE l.tenant_id=? AND
      COALESCE((SELECT count FROM admission_usage WHERE tenant_id=l.tenant_id AND resource='fleet' AND bucket=${day}),0)<l.fleet_day AND
      COALESCE((SELECT count FROM admission_usage WHERE tenant_id=l.tenant_id AND resource='fleet' AND bucket=${month}),0)<l.fleet_month
      ${auth?`AND COALESCE((SELECT count FROM admission_usage WHERE tenant_id=l.tenant_id AND resource=? AND bucket=${day}),0)<l.device_day`:''})`:'1=1')+(globalMetered?` AND EXISTS(SELECT 1 FROM global_request_limits l WHERE singleton=1 AND
        COALESCE((SELECT count FROM global_admission_usage WHERE bucket=${day}),0)<l.day_limit AND
        COALESCE((SELECT count FROM global_admission_usage WHERE bucket=${month}),0)<l.month_limit)`:'');
    const resultSQL=typeof code==='string'?'?':code.sql,resultArgs=typeof code==='string'?[code]:code.args;
    const statements=[prepare(`INSERT INTO request_commits(tenant_id,request_id,result,created_at)
      SELECT ?,?,${resultSQL},$NOW WHERE (${authorization}) AND (${guard}) AND (${quota})`,[tenant,id,...resultArgs,...authArgs,...args,...quotaArgs])];
    for(const [sql,params=[]] of writes)statements.push(prepare(sql,params));
    if(metered)for(const [resource,period]of [['fleet','day'],['fleet','month'],...(auth?[[auth.device,'day']]:[])]){
      const bucket=period==='day'?"date($TIME/1000,'unixepoch')":"strftime('%Y-%m',$TIME/1000,'unixepoch')";
      statements.push(prepare(`INSERT INTO admission_usage(tenant_id,resource,bucket,count) SELECT ?,?,${bucket},1 WHERE $COMMIT
        ON CONFLICT(tenant_id,resource,bucket) DO UPDATE SET count=count+1`,[tenant,resource]));
    }
    if(globalMetered)for(const bucket of ["date($TIME/1000,'unixepoch')","strftime('%Y-%m',$TIME/1000,'unixepoch')"])
      statements.push(prepare(`INSERT INTO global_admission_usage(bucket,count) SELECT ${bucket},1 WHERE $COMMIT ON CONFLICT(bucket) DO UPDATE SET count=count+1`));
    if(auth)statements.push(prepare(`INSERT INTO nonces(tenant_id,device_id,nonce,request_hash,expires_at)
      SELECT ?,?,?,?,$TIME+600000 WHERE $COMMIT ON CONFLICT(tenant_id,device_id,nonce) DO UPDATE SET request_hash=excluded.request_hash,expires_at=excluded.expires_at`,[tenant,auth.device,auth.nonce,auth.requestHash]));
    if(audit)statements.push(prepare(`INSERT INTO audit_events(tenant_id,audit_id,actor_kind,actor_id,action,resource_id,epoch,result,created_at)
      SELECT ?,?,?,?,?,?,?,?,$TIME WHERE $COMMIT`,[tenant,id,admin?'admin':auth?'device':'enrollment',admin?.subject??auth?.device??'enrollment',audit.action,audit.resource,auth?.epoch??null,code]));
    statements.push(this.stmt(tenant,'SELECT result,created_at FROM request_commits WHERE tenant_id=? AND request_id=?',[id]));
    const result=await this.db.batch(statements);
    if(!result.at(-1).results[0]) {
      now=(await this.db.prepare('SELECT unixepoch()*1000 AS now').first()).now;
      if(admin && admin.expiresAt<=now)throw new HttpError(401,'ACCESS_DENIED');
      if(admin && admin.csrfExpiresAt!==undefined && admin.csrfExpiresAt<=now)throw new HttpError(403,'CSRF_DENIED');
      if(admin && (admin.guard?!await prepare('SELECT 1 AS permitted WHERE '+admin.guard.sql,admin.guard.args).first():!await this.membership(tenant,admin))) throw new HttpError(403,'MEMBERSHIP_DENIED');
      if(auth) {
        const current=await this.credential(tenant,auth.device,auth.key);
        if(!current || ['suspended','revoked'].includes(current.device_state)||current.status==='revoked'||current.expires_at!==null&&current.expires_at<=now)
          throw new HttpError(403,'DEVICE_DENIED');
      }
      if(auth && Math.abs(now-auth.signedAt)>300000)throw new HttpError(401,'UNAUTHENTICATED');
      if(metered && !await this.one(tenant,'SELECT tenant_id FROM request_limits WHERE tenant_id=?')) throw new HttpError(503,'LIMITS_UNAVAILABLE');
      if(globalMetered&&!await this.db.prepare('SELECT singleton FROM global_request_limits WHERE singleton=1').first())throw new HttpError(503,'GLOBAL_LIMITS_UNAVAILABLE');
      if((metered||globalMetered) && !await prepare('SELECT '+quota+' AS permitted',quotaArgs).first().then(r=>r.permitted)) throw new HttpError(429,'REQUEST_LIMIT');
      throw new HttpError(409,'STATE_CONFLICT');
    }
    this.acceptedAt=result.at(-1).results[0].created_at;
    return result.at(-1).results[0].result;
  }
  async cleanup(tenant,now,{scope:target=null,guard=null}={}) {
    this.tenant(tenant);
    if(!guard) {
      if(tenant!=='self')throw new HttpError(403,'SCOPE_DENIED');
      guard={sql:'EXISTS(SELECT 1 FROM realm_settings WHERE realm_id=1 AND initialized=0 AND realm_epoch IS NULL)',args:[]};
    }
    if(target&&target.tenant!==tenant||tenant!=='self'&&!target)throw new HttpError(403,'SCOPE_DENIED');
    const scoped=target?' AND installation_id=? AND environment=?':'',scopeArgs=target?[target.installation,target.environment]:[];
    const deviceFilter=table=>target?` AND EXISTS(SELECT 1 FROM devices d WHERE d.tenant_id=${table}.tenant_id AND d.device_id=${table}.device_id AND d.installation_id=? AND d.environment=?)`:'';
    const enrollmentExpired="(state='issued' AND token_expires_at<=$TIME OR state IN ('claimed','admin_approved') AND pending_expires_at<=$TIME)";
    return this.commit(tenant,crypto.randomUUID(),now,'cleaned',guard.sql,guard.args,[
      [`DELETE FROM nonces WHERE tenant_id=? AND expires_at<=$TIME${deviceFilter('nonces')} AND $COMMIT`,[tenant,...scopeArgs]],
      [`DELETE FROM ingest_receipts WHERE tenant_id=? AND expires_at<=$TIME${deviceFilter('ingest_receipts')} AND $COMMIT`,[tenant,...scopeArgs]],
      [`DELETE FROM request_commits WHERE tenant_id=? AND created_at<$TIME-86400000${target?' AND (SELECT COUNT(*) FROM installations WHERE tenant_id=?)=1':''} AND $COMMIT`,[tenant,...(target?[tenant]:[])]],
      [`INSERT INTO audit_events(tenant_id,audit_id,actor_kind,actor_id,action,resource_id,result,created_at)
        SELECT tenant_id,lower(hex(randomblob(16))),'system','expiry','ENROLLMENT_EXPIRED',enrollment_id,'expired',$TIME FROM enrollments
        WHERE tenant_id=?${scoped} AND ${enrollmentExpired} AND $COMMIT`,[tenant,...scopeArgs]],
      [`UPDATE enrollments SET state='expired' WHERE tenant_id=?${scoped} AND ${enrollmentExpired} AND $COMMIT`,[tenant,...scopeArgs]],
      [`UPDATE devices SET state='revoked',policy_epoch=policy_epoch+1 WHERE tenant_id=?${scoped} AND state='pending' AND EXISTS(SELECT 1 FROM enrollments e WHERE e.tenant_id=devices.tenant_id AND e.device_id=devices.device_id AND e.installation_id=devices.installation_id AND e.environment=devices.environment AND e.state IN ('expired','rejected')) AND $COMMIT`,[tenant,...scopeArgs]],
      [`UPDATE device_credentials SET status='revoked' WHERE tenant_id=? AND status IN ('pending','prepared','retiring') AND expires_at<=$TIME${deviceFilter('device_credentials')} AND $COMMIT`,[tenant,...scopeArgs]],
    ]);
  }
}
