import test from 'node:test';
import assert from 'node:assert/strict';
import { fleetDatabase, NOW } from './support.js';
import { activateDirectSession, completeDirectSession, extendDirectSession, maintainDirectSessions, requestDirectSession } from '../fleet/support/direct-access.js';

const u=n=>`${'0'.repeat(8)}-0000-4000-8000-${String(n).padStart(12,'0')}`;
const ids={device:u(1),case:u(2),session:u(3),consent:u(4),mfa:u(5),approval:u(6),ext:u(7)};
function db(){
 const d=fleetDatabase();
 d.sqlite.exec(`INSERT INTO devices(tenant_id,device_id,installation_id,environment,alias,state,created_at) VALUES('self','${ids.device}','self','synthetic','mac','active',1);
 INSERT INTO support_cases(tenant_id,case_id,installation_id,environment,device_id,product,purpose_code,state,case_epoch,policy_epoch,device_epoch,realm_epoch,created_by,creator_issuer,creator_subject,created_at,expires_at,content_expires_at)
 VALUES('self','${ids.case}','self','synthetic','${ids.device}','hermes-mcs','PROCESS_STALL','open',1,1,1,'r','${'a'.repeat(64)}','https://synthetic.cloudflareaccess.com','synthetic-owner',${NOW},${NOW+7200000},${NOW+10800000})`);
 return d;
}
const body=(over={})=>({session_id:ids.session,case_id:ids.case,device_id:ids.device,kind:'ssh',connection_method:'cloudflared_tunnel',operator_ref:'operator',ticket_id:'T-1',purpose:'synthetic support',customer_consent_id:ids.consent,mfa_receipt_id:ids.mfa,starts_at:NOW,expires_at:NOW+1800000,non_admin_account:true,patient_data_read:false,lan_routing:false,allow_root:false,port_forwarding:'disabled',agent_forwarding:false,file_transfer:false,recording_enabled:false,clipboard_enabled:false,screen_view_scope:null,screen_retention:null,...over});

test('R8 SSH requires bounded non-admin session and activates only inside window',async()=>{
 const d=db();assert.equal((await requestDirectSession(d,'self',body(),NOW)).status,'requested');assert.equal(await activateDirectSession(d,'self',ids.session,NOW),true);
 await assert.rejects(requestDirectSession(d,'self',body({session_id:u(8),allow_root:true}),NOW),/DIRECT_PRIVILEGE_DENIED/);
 await assert.rejects(requestDirectSession(d,'self',body({session_id:u(8),expires_at:NOW+1800001}),NOW),/INVALID_DIRECT_SESSION/);d.close();
});
test('R8 screen sharing is a separate no-recording no-clipboard contract',async()=>{
 const d=db();await assert.rejects(requestDirectSession(d,'self',body({kind:'screen'}),NOW),/INVALID_CONNECTION_METHOD/);
 assert.equal((await requestDirectSession(d,'self',body({kind:'screen',connection_method:'vnc_tunnel',screen_view_scope:'mcs window',screen_retention:'no retention'}),NOW)).status,'requested');d.close();
});
test('R8 extension requires fresh approval and watchdog never extends active access',async()=>{
 const d=db();await requestDirectSession(d,'self',body(),NOW);await activateDirectSession(d,'self',ids.session,NOW);
 assert.equal(await extendDirectSession(d,'self',{extension_id:ids.ext,session_id:ids.session,approval_id:ids.approval,mfa_receipt_id:u(9),new_expires_at:NOW+3600000},NOW),true);
 assert.deepEqual(await maintainDirectSessions(d,'self',NOW+3600000),[{session_id:ids.session,action:'terminate_required'}]);
 await assert.rejects(completeDirectSession(d,'self',ids.session,{sessions_terminated:[],child_processes_terminated:0,authorized_keys_removed:true,tunnel_token_revoked:true,existing_services_untouched:true,residuals:['key']},NOW+3600001),/DIRECT_TEARDOWN_INCOMPLETE/);
 assert.equal(await completeDirectSession(d,'self',ids.session,{sessions_terminated:['s1'],child_processes_terminated:0,authorized_keys_removed:true,tunnel_token_revoked:true,existing_services_untouched:true,residuals:[]},NOW+3600001),true);d.close();
});

test('R8 case expiry boundary admits exact expiry and denies one millisecond beyond',async()=>{
 const d=db();
 d.sqlite.exec(`UPDATE support_cases SET expires_at=${NOW+900000} WHERE case_id='${ids.case}'`);
 assert.equal((await requestDirectSession(d,'self',body({expires_at:NOW+900000}),NOW)).status,'requested');
 await assert.rejects(requestDirectSession(d,'self',body({session_id:u(8),expires_at:NOW+900001}),NOW),/DIRECT_CASE_WINDOW_DENIED/);
 d.close();
 const e=db();
 await requestDirectSession(e,'self',body(),NOW);
 await activateDirectSession(e,'self',ids.session,NOW);
 for (const [ext,appr,target] of [[ids.ext,ids.approval,NOW+3600000],[u(10),u(11),NOW+5400000],[u(12),u(13),NOW+7200000]])
  assert.equal(await extendDirectSession(e,'self',{extension_id:ext,session_id:ids.session,approval_id:appr,mfa_receipt_id:u(9),new_expires_at:target},NOW),true);
 await assert.rejects(extendDirectSession(e,'self',{extension_id:u(14),session_id:ids.session,approval_id:u(15),mfa_receipt_id:u(16),new_expires_at:NOW+7200001},NOW),/DIRECT_EXTENSION_DENIED/);
 e.close();
});
