import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as C from '../fleet/releases/contracts.js';
import * as W from '../fleet/releases/apply-wire.js';
import * as S from '../fleet/releases/signatures.js';
import * as R from '../fleet/releases/registration.js';

// Malformed caller-owned inputs must surface the fixed contract errors, never a native TypeError.
const X=JSON.parse(readFileSync(new URL('../contracts/releases/apply-vectors.json',import.meta.url),'utf8'));
const H='a'.repeat(64),NOW=X.now,O={now:NOW};
const fixed=(fn,...args)=>assert.throws(fn,e=>typeof e?.status==='number'&&!(e instanceof TypeError),undefined,'native TypeError leaked');
const rejects=(p,...args)=>assert.rejects(p,e=>typeof e?.status==='number'&&!(e instanceof TypeError),undefined,'native TypeError leaked');

test('release contract options objects: null, primitive and array options are fixed contract errors',async()=>{
  fixed(C.validateReleaseTrust,null,null);
  await rejects(C.validateReleaseAttestation(null,null),null);
  await rejects(C.observeRelease(null,null,null),null);
  await rejects(C.validateReleasePlan(null,null),null);
  fixed(C.releasePlanBlockers,null,null,null,null,null);
  for(const [fn,v] of [[W.validateApplyIntent,X.intent],[W.validateApplyApproval,X.approval],[W.validateApplyPreview,X.preview],[W.validateApplyOperation,X.operation],
    [W.validateApplyGrant,X.grant],[W.validateApplyLocalReceipt,X.localReceipt],[W.validateApplyAcceptance,X.acceptance],[W.validateApplyAdmission,X.admission],
    [W.validateApplyResult,X.result],[W.validateApplyPreconditions,X.preconditions]])fixed(fn,v,null);
  fixed(W.validateApplyControl,'report',X.controls.report,null);
  await rejects(W.hashApplyReport(X.controls.report,null),null);
  await rejects(W.validateApplyTypedPayload('release-apply-operation',X.operation,null),null);
  await rejects(W.validateApplyAuthorization(null),null);
  await rejects(W.validateApplyOutcome(X.controls.report,null),null);
  await rejects(W.validateApplyGrantWitness(null),null);
  await rejects(S.verifyReleaseBootstrap(null,null),null);
  await rejects(S.verifyReleaseRootChain(null,null),null);
  await rejects(S.verifyReleaseRoot(null,null),null);
  await rejects(S.verifyReleaseAttestation(null,null),null);
  fixed(R.validateRegistrationProof,null,null);
  fixed(R.validateRegistrationRequest,null,null);
});

test('release contract malformed top-level inputs: fixed errors, no TypeError',async()=>{
  for(const v of [null,5,'x',[],true]) {
    fixed(W.validateApplyIntent,v,O);
    fixed(W.validateApplyControl,'report',v,{now:NOW});
    fixed(W.validateApplyAdmin,'read',v);
    fixed(W.validateApplyPolicy,v);
    fixed(R.validateRegistrationProof,v,{now:NOW});
    fixed(C.validateReleaseState,v);
  }
  assert.equal(W.completeApplyResult(null),false);assert.equal(W.completeApplyResult(5),false);assert.equal(W.completeApplyResult('x'),false);
  await rejects(W.hashApplyChangeBinding(null),null);await rejects(W.hashApplyChangeBinding(5),null);await rejects(W.hashApplyChangeBinding('x'),null);
  await rejects(W.validateApplyAuthorization({operation:null,approval:null,preview:null,localReceipt:null,acceptance:null,registration:null,expected:null}),null);
  await rejects(W.validateApplyAuthorization({operation:X.operation,approval:X.approval,preview:X.preview,localReceipt:X.localReceipt,acceptance:X.acceptance,registration:null,expected:X.expected,now:NOW}),null);
  await rejects(W.validateApplyGrantWitness({plan:null,attestation:null,trust:null,preconditions:null,state:null,now:NOW}),null);
  await rejects(W.validateApplyGrantWitness({plan:{preconditions:X.preconditions},attestation:{},trust:null,preconditions:X.preconditions,state:X.controls.plan_report.state,now:NOW}),null);
  await rejects(W.validateApplyGrantWitness({plan:{preconditions:X.preconditions},attestation:null,trust:{policy:{}},preconditions:X.preconditions,state:X.controls.plan_report.state,now:NOW}),null);
  await rejects(W.validateApplyOutcome(null,{operation:X.operation,grant:X.grant,admission:X.admission,now:NOW}),null);
  for(const stored of [null,5,'x',[],{released_prestart:'yes'}]) {
    fixed(W.decideApplyReport,{report:X.controls.report,reportHash:H,stored,verifiedResultSupported:false});
  }
  for(const report of [null,5,'x',[],{sequence:'x',state:'running',result:null},{sequence:1,state:'bogus',result:null},{sequence:1,state:'running',result:5},{sequence:1,state:'running'}]) {
    fixed(W.decideApplyReport,{report,reportHash:H,stored:{},verifiedResultSupported:false});
  }
});
