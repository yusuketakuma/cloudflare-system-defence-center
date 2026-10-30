import { spawn } from 'node:child_process';
import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { strictJSON, exactFields } from '../src/security.js';
import { uuid } from './crypto.js';
import { authorityOperatorMain } from './provision-operator.js';

const ENTRY=fileURLToPath(import.meta.url);
const unknown=()=>({state:'unknown',cleanup:'unconfirmed'});
const successful=result=>result.state==='validated-not-applied'||result.state==='configured'&&result.cleanup==='confirmed';

function fixedResult(line) {
  try {
    const value=strictJSON(line),fields=['state','approval_id','policy_hash','impact'];
    if(value.state==='configured')fields.push('policy_revision','cleanup');
    else if(value.state==='unknown')fields.push('cleanup');
    else if(value.state!=='validated-not-applied')return null;
    exactFields(value,fields);
    const apply=value.impact==='supersede-release-apply-authority-all-tenants';
    if(!uuid(value.approval_id)||typeof value.policy_hash!=='string'||!/^[0-9a-f]{64}$/.test(value.policy_hash)
      ||!apply&&value.impact!=='revoke-all-active-provision-heads')return null;
    if(value.state==='configured'&&(apply?!(Number.isSafeInteger(value.policy_revision)&&value.policy_revision>0):!uuid(value.policy_revision)))return null;
    if(value.state!=='validated-not-applied'&&!['confirmed','unconfirmed'].includes(value.cleanup))return null;
    return value;
  } catch {return null;}
}

export async function superviseAuthorityOperator(args,{entryPath=ENTRY,timeoutMs=150000}={}) {
  return new Promise(resolve=>{
    let child,timer,finished=false,exited=false,stopped=false,killSent=false,outputEnded=false,last=null,line='',discard=false;
    const killOwned=()=>{
      // Never signal a reaped child: its former process-group ID may already have been reused.
      if(!killSent&&child?.pid&&!exited&&child.exitCode===null&&child.signalCode===null) {
        killSent=true;
        try {process.kill(-child.pid,'SIGKILL');}catch{}
      }
    };
    const cleanup=()=>{
      clearTimeout(timer);
      process.off('SIGINT',stop);process.off('SIGTERM',stop);process.off('exit',killOwned);
      child?.off('error',stop);child?.off('exit',onExit);
      child?.stdout?.off('data',collect);child?.stdout?.off('end',onEnd);child?.stdout?.off('error',stop);
    };
    const finish=result=>{
      if(finished)return;
      finished=true;cleanup();child?.stdout?.destroy();child?.unref();resolve(result);
    };
    const stop=()=>{
      if(finished)return;
      stopped=true;
      if(!child?.pid||exited||child.exitCode!==null||child.signalCode!==null)finish(unknown());
      else killOwned();
    };
    const record=()=>{
      if(!discard){const value=fixedResult(line);if(value)last=value;}
      line='';discard=false;
    };
    const collect=chunk=>{
      for(const character of chunk.toString('utf8')) {
        if(character==='\n')record();
        else if(!discard) {
          if(line.length>=4096){line='';discard=true;}else line+=character;
        }
      }
    };
    const completed=()=>{
      if(!exited||!outputEnded)return;
      if(last&&(child.signalCode!==null||child.exitCode!==0&&successful(last))) {
        const {state,cleanup,policy_revision,...metadata}=last;
        finish({state:'unknown',...metadata,cleanup:'unconfirmed'});
      } else finish(last??unknown());
    };
    const onExit=()=>{exited=true;if(stopped)finish(unknown());else completed();};
    const onEnd=()=>{record();outputEnded=true;completed();};
    try {
      child=spawn(process.execPath,[entryPath,'--child',...args],{detached:true,stdio:['ignore','pipe','ignore']});
      child.once('error',stop);child.once('exit',onExit);
      child.stdout.on('data',collect);child.stdout.once('end',onEnd);child.stdout.once('error',stop);
      process.once('SIGINT',stop);process.once('SIGTERM',stop);process.once('exit',killOwned);
      timer=setTimeout(stop,timeoutMs);
    } catch {stop();}
  });
}

export async function provisionOperatorCliMain(args) {
  if(args[0]==='--child')return authorityOperatorMain(args.slice(1));
  if(!args.includes('--apply'))return authorityOperatorMain(args);
  const result=await superviseAuthorityOperator(args);
  console.log(JSON.stringify(result));
  return successful(result)?0:1;
}

let entry=false;
try {entry=Boolean(process.argv[1])&&realpathSync(process.argv[1])===realpathSync(ENTRY);}catch{}
if(entry)process.exitCode=await provisionOperatorCliMain(process.argv.slice(2));
