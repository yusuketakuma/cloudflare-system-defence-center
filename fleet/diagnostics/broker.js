import { HttpError, readJSON } from '../../src/security.js';
import { FleetRepository } from '../repository.js';
import { boundary, scope, response, verifyDevice } from '../crypto.js';
import { resolveDeviceScope } from '../tenancy.js';
import { platformFault, PLATFORM_CODES } from './contracts.js';
import { enabled } from './shared.js';
import { reportDiagnosticEvents, statusDiagnosticEvents, grantDiagnosticConsent, revokeDiagnosticConsent, readDiagnosticConsents, readDiagnosticEvents, deleteDiagnosticEvents, readDiagnosticDeletion } from './events.js';
import { approveCaseArtifact, submitCaseArtifact, readCaseArtifacts } from './artifacts.js';

export const DIAGNOSTIC_DEVICE_ROUTES=Object.freeze({
  '/v2/diagnostics/events/report':reportDiagnosticEvents,
  '/v2/diagnostics/events/status':statusDiagnosticEvents,
  '/v2/diagnostics/case-artifacts/submit':submitCaseArtifact,
});
export const DIAGNOSTIC_ADMIN_ROUTES=Object.freeze({
  '/admin/v1/diagnostics/consents/grant':grantDiagnosticConsent,
  '/admin/v1/diagnostics/consents/revoke':revokeDiagnosticConsent,
  '/admin/v1/diagnostics/consents/read':readDiagnosticConsents,
  '/admin/v1/diagnostics/events/read':readDiagnosticEvents,
  '/admin/v1/diagnostics/events/delete':deleteDiagnosticEvents,
  '/admin/v1/diagnostics/events/deletion':readDiagnosticDeletion,
  '/admin/v1/diagnostics/case-artifacts/approve':approveCaseArtifact,
  '/admin/v1/diagnostics/case-artifacts/read':readCaseArtifacts,
});

export async function diagnosticsAdminMutation(path,body,env,s,repo,admin,id,now,options={}) {
  enabled(env);
  if(!Object.hasOwn(DIAGNOSTIC_ADMIN_ROUTES,path))throw new HttpError(400,'UNKNOWN_ROUTE');
  return DIAGNOSTIC_ADMIN_ROUTES[path](body,env,s,repo,admin,id,now,options);
}

/** Route factory for the root's existing support host; not a separate Worker. observer is the injected ERR-05 sink. */
export function createDiagnosticsBroker(clock=()=>Date.now(),{observer=null}={}) {
  return {async fetch(request,env) {
    const id=crypto.randomUUID();
    try {
      const path=boundary(request,env,'SUPPORT_HOST');enabled(env);scope(env);
      if(request.method!=='POST'||request.headers.has('range')||!Object.hasOwn(DIAGNOSTIC_DEVICE_ROUTES,path))throw new HttpError(400,'UNKNOWN_ROUTE');
      const {raw,body}=await readJSON(request),now=clock();
      if(raw[0]===239&&raw[1]===187&&raw[2]===191)throw new HttpError(400,'INVALID_JSON');
      const s=await resolveDeviceScope(env.FLEET_DB,{device_id:request.headers.get('x-sdc-device'),key_id:request.headers.get('x-sdc-key-id')},env);
      if(s.environment!==env.ENVIRONMENT)throw new HttpError(403,'SCOPE_DENIED');
      const repo=new FleetRepository(env.FLEET_DB,clock,{tenant:s.tenant,globalLimits:true}),auth=await verifyDevice(request,raw,env,s,repo,now);
      return response(200,await DIAGNOSTIC_DEVICE_ROUTES[path](body,env,s,repo,auth,id,now),id);
    } catch(error) {
      if(env.DIAGNOSTICS_ENABLED==='true'&&(!(error instanceof HttpError)||error.status>=500))await platformFault(observer,{component:'diagnostics',code:error instanceof HttpError&&PLATFORM_CODES.includes(error.code)?error.code:'UNEXPECTED'},clock());
      return response(error instanceof HttpError?error.status:503,{code:error instanceof HttpError?error.code:'DIAGNOSTICS_UNAVAILABLE'},id);
    }
  }};
}

export default createDiagnosticsBroker();
