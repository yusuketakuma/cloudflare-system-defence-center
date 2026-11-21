import { createPlatformLogObserver, reportPlatformFailure } from '../diagnostics/platform-logs.js';
import { HttpError, readJSON, strictJSON } from '../../src/security.js';
import { FleetRepository } from '../repository.js';
import { boundary, scope, response, verifyDevice } from '../crypto.js';
import { resolveDeviceScope } from '../tenancy.js';
import { provisionDeviceGuard } from '../provision.js';
import { createDiagnosticsBroker } from '../diagnostics/broker.js';
import { createTransferBroker, transferAdminMutation } from './transfers.js';
import { createConfigurationBroker, configurationAdminMutation } from './configurations.js';
import { createReleaseBroker } from '../releases/wire.js';
import { createReleaseApplyBroker, releaseApplyAdminMutation } from '../releases/apply.js';
import { createAutoBroker } from '../releases/auto/broker.js';
import { createPublicationBroker } from '../releases/auto/publication-broker.js';
import { openCase, consentCase, assignCase, closeCase, readCase } from './cases.js';
import { proposeOperation, approveOperation, readOperations, pollOperations, admitOperation, grantOperation, reportOperation } from './operations.js';
import { previewConsent } from './preview.js';
import { acceptConsent } from './consent.js';
import { readOperationStatus } from './receipts.js';
import { exportEvidencePack } from './evidence.js';
import { registerRestartService, revokeRestartService, readRestartRegistration, proposeRestart, approveRestart, readRestarts, recordRestartInspection, previewRestart, acceptRestart, pollRestarts, admitRestart, grantRestart, reportRestart, statusRestart } from './restarts.js';

function enabled(env) {
  if(env.SUPPORT_ENABLED!=='true'||typeof env.REALM_EPOCH!=='string')throw new HttpError(403,'SCOPE_DENIED');
}
function signing(env,prefix='SUPPORT_') {
  try {
    const pins=env[prefix+'PINNED_KEYS'],privateKey=env[prefix+'PRIVATE_KEY'],kid=env[prefix+'SIGNING_KID'];
    if(typeof pins!=='string'||pins.length>16384||typeof privateKey!=='string'||privateKey.length>8192||typeof kid!=='string')throw new Error();
    const keys=strictJSON(pins);
    if(!Array.isArray(keys)||keys.length<1||keys.length>8)throw new Error();
    return {kid,privateKey,keys};
  } catch {throw new HttpError(503,'SUPPORT_SIGNING_UNAVAILABLE');}
}

export async function supportAdminMutation(path,body,env,s,repo,admin,id,now,options={}) {
  if(path.startsWith('/admin/v1/support/configurations/'))return configurationAdminMutation(path,body,env,s,repo,admin,id,now,options);
  if(path.startsWith('/admin/v1/support/releases/'))return releaseApplyAdminMutation(path,body,env,s,repo,admin,id,now,options);
  enabled(env);
  if(path.startsWith('/admin/v1/support/transfers/'))return transferAdminMutation(path,body,env,s,repo,admin,id,now,options);
  const routes={
    '/admin/v1/support/cases/open':openCase,
    '/admin/v1/support/cases/consent':consentCase,
    '/admin/v1/support/cases/assign':assignCase,
    '/admin/v1/support/cases/close':closeCase,
    '/admin/v1/support/cases/read':readCase,
    '/admin/v1/support/cases/evidence':(body,env,s,repo,admin,id,now,options)=>exportEvidencePack(body,env,s,repo,admin,id,now,{signing:signing(env,'SUPPORT_EVIDENCE_')}),
    '/admin/v1/support/operations/propose':proposeOperation,
    '/admin/v1/support/operations/read':readOperations,
    '/admin/v1/support/restarts/services/register':registerRestartService,
    '/admin/v1/support/restarts/services/revoke':revokeRestartService,
    '/admin/v1/support/restarts/operations/propose':proposeRestart,
    '/admin/v1/support/restarts/operations/approve':approveRestart,
    '/admin/v1/support/restarts/operations/read':readRestarts,
  };
  if(path==='/admin/v1/support/operations/approve')return approveOperation(body,env,s,repo,admin,id,now,options);
  const handler=routes[path];if(!handler)throw new HttpError(400,'UNKNOWN_ROUTE');
  return handler(body,env,s,repo,admin,id,now,options);
}

export function createSupportBroker(clock=()=>Date.now(),{observer=null}={}) {
  const diagnostics=createDiagnosticsBroker(clock,{observer});
  const transfers=createTransferBroker(clock,{observer});
  const configurations=createConfigurationBroker(clock,{observer});
  const releases=createReleaseBroker(clock,{observer});
  const applies=createReleaseApplyBroker(clock,{observer});
  const auto=createAutoBroker(clock,{observer});
  const publications=createPublicationBroker(clock,{observer});
  return {async fetch(request,env) {
    const id=crypto.randomUUID();
    try {
      const path=boundary(request,env,'SUPPORT_HOST');
      if(path.startsWith('/v2/diagnostics/'))return await diagnostics.fetch(request,env);
      if(path.startsWith('/v2/releases/apply/'))return await applies.fetch(request,env);
      if(path.startsWith('/v2/releases/'))return await releases.fetch(request,env);
      if(path.startsWith('/v2/support/transfers/'))return await transfers.fetch(request,env);
      if(path.startsWith('/v2/support/configurations/'))return await configurations.fetch(request,env);
      if(path.startsWith('/v3/mcs/publications/'))return await publications.fetch(request,env);
      if(path.startsWith('/v3/mcs/'))return await auto.fetch(request,env);
      enabled(env);scope(env);
      const routes={
        '/v2/support/cases/preview':previewConsent,
        '/v2/support/cases/accept':acceptConsent,
        '/v2/support/requests/poll':pollOperations,
        '/v2/support/operations/admit':admitOperation,
        '/v2/support/operations/grant':grantOperation,
        '/v2/support/operations/report':reportOperation,
        '/v2/support/operations/status':readOperationStatus,
        '/v2/support/restarts/services/read':readRestartRegistration,
        '/v2/support/restarts/inspections/report':recordRestartInspection,
        '/v2/support/restarts/cases/preview':previewRestart,
        '/v2/support/restarts/cases/accept':acceptRestart,
        '/v2/support/restarts/requests/poll':pollRestarts,
        '/v2/support/restarts/operations/admit':admitRestart,
        '/v2/support/restarts/operations/grant':grantRestart,
        '/v2/support/restarts/operations/report':reportRestart,
        '/v2/support/restarts/operations/status':statusRestart,
      };
      if(request.method!=='POST'||request.headers.has('range')||!Object.hasOwn(routes,path))throw new HttpError(400,'UNKNOWN_ROUTE');
      const {raw,body}=await readJSON(request),now=clock();
      if(path.startsWith('/v2/support/restarts/')&&raw[0]===239&&raw[1]===187&&raw[2]===191)throw new HttpError(400,'INVALID_JSON');
      const s=await resolveDeviceScope(env.FLEET_DB,{device_id:request.headers.get('x-sdc-device'),key_id:request.headers.get('x-sdc-key-id')},env);
      if(s.environment!==env.ENVIRONMENT)throw new HttpError(403,'SCOPE_DENIED');
      const repo=new FleetRepository(env.FLEET_DB,clock,{tenant:s.tenant,globalLimits:true}),auth=await verifyDevice(request,raw,env,s,repo,now);
      if(!path.endsWith('/status')&&!path.endsWith('/report')||path==='/v2/support/restarts/inspections/report') {
        const current=await provisionDeviceGuard(env,s,repo,auth,path.startsWith('/v2/support/restarts/')?'restart':'support');
        const commit=repo.commit.bind(repo);
        // Handler-specific credential checks must not replace the provisioning condition.
        repo.commit=(tenant,id,now,code,guard,args,writes,options)=>commit(tenant,id,now,code,`(${guard}) AND (${current.sql})`,[...args,...current.args],writes,options);
      }
      const data=await routes[path](body,env,s,repo,auth,id,now,...(path.endsWith('/grant')||path.endsWith('/poll')||path.endsWith('/preview')||path.endsWith('/accept')?[signing(env,path.startsWith('/v2/support/restarts/')?'SUPPORT_RESTART_':'SUPPORT_')]:[]));
      return response(200,data,id);
    } catch(error) {
      await reportPlatformFailure(observer,'support',error,env,clock());
      return response(error instanceof HttpError?error.status:503,{code:error instanceof HttpError?error.code:'SUPPORT_UNAVAILABLE'},id);
    }
  },async scheduled(_event,env) {
    // R4c cleanup has its own worker/cron and R2 binding; ingest/heartbeat keeps its original budgets and bindings.
    if(!env.SUPPORT_ARTIFACTS)return;
    try {
    const scopes=(await env.FLEET_DB.prepare('SELECT tenant_id AS tenant,installation_id AS installation,environment FROM installations WHERE environment=? ORDER BY tenant_id,installation_id LIMIT 101').bind(env.ENVIRONMENT).all()).results;
    if(scopes.length>100)throw new HttpError(503,'SCHEDULER_SCOPE_LIMIT');
    let failures=0;
    for(const s of scopes)try {await transfers.scheduled(env,s,new FleetRepository(env.FLEET_DB,clock,{tenant:s.tenant,globalLimits:true}));}catch {failures++;}
    if(failures)throw new HttpError(503,'SUPPORT_TRANSFER_UNAVAILABLE');
    } catch(error) {
      await reportPlatformFailure(observer,'retention',error,env,clock());
      throw error;
    }
  }};
}

export default createSupportBroker(undefined,{observer:createPlatformLogObserver()});
