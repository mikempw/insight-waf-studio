// A browser supplies a proposal, never a verification result, inverse or target.
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {isDeepStrictEqual} from 'node:util';
import {runInNewContext} from 'node:vm';
import {ruleBatch} from '../public/change-wizard.mjs';
import {boundRecovery,combinedConstraint} from '../public/rollback-evidence.mjs';
import {hash} from './live-verify.mjs';

export function requirePlan(ok,reason){if(!ok)throw Error(reason)}
const check=requirePlan;
const priority=/^modify ltm pool (\/[a-zA-Z0-9_-][\w.-]*(?:\/[a-zA-Z0-9_-][\w.-]*)+) members modify \{ (\/[a-zA-Z0-9_-][\w.-]*(?:\/[a-zA-Z0-9_-][\w.-]*)+):([1-9]\d{0,4}) \{ priority-group (0|[1-9]\d{0,4}) \} \}$/;
export function compileProposal(change){
 check(typeof change==='string'&&change.length>0&&change.length<=32000,'PROPOSAL');
 const lines=change.split('\n');
 check(lines.length<=32&&lines.every(l=>/^[a-zA-Z0-9_./:{} -]{1,1024}$/.test(l)),'UNSUPPORTED_SYNTAX');
 const rows=lines.map(command=>{
  const m=priority.exec(command);
  if(m){
   check(+m[3]<=65535&&+m[4]<=65535,'PRIORITY_RANGE');
   return {command,object:m[1],member:m[2],port:m[3],value:m[4],task:'Priority'};
  }
  try{
   const [row]=ruleBatch(command);
   if(row.command===command)return row;
  }catch{}
  throw Error('UNSUPPORTED_TASK');
 });
 for(const row of rows){
  const [action,module,kind,profile]=row.command.split(' ');
  row.key=module+' '+kind+' '+(kind==='profile'?profile+' ':'')+row.object;
  row.create=action==='create';
 }
 check(new Set(rows.map(r=>r.key)).size===rows.length,'REPEATED_OBJECT');
 return rows;
}
function validInverse(row,cmd){
 if(row.create)return cmd==='delete '+row.key;
 if(row.task==='Priority'){
  const m=priority.exec(cmd);
  return !!m&&m[1]===row.object&&m[2]===row.member&&m[3]===row.port&&+m[4]<=65535;
 }
 if(row.task==='TLS profile')return cmd==='modify '+row.key+' profiles delete { /Common/clientssl }';
 const prefix=row.command.slice(0,row.command.lastIndexOf(' ')+1);
 return cmd.startsWith(prefix)&& (row.task==='Node connection limit'?
  /^\d{1,10}$/.test(cmd.slice(prefix.length)):
  /^(?:none|\/[\w-][\w.-]*(?:\/[\w-][\w.-]*)+)$/.test(cmd.slice(prefix.length)));
}
export function inverseLines(rows,script){
 const lines=script.trimEnd().split('\n');
 check(lines.length===rows.length&&rows.every(r=>lines.filter(l=>validInverse(r,l)).length===1),'UNSUPPORTED_INVERSE');
 return lines;
}
const native=fileURLToPath(new URL('../offline/bin/linux-x86_64/bigip-offline',import.meta.url));
const worker=readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8');
export async function qualifyTransaction(base,change){
 const rows=compileProposal(change);
 const ctx={atob,TextDecoder,TextEncoder,postMessage:r=>ctx.response=structuredClone(r)};
 runInNewContext(worker,ctx);
 const target='17.5.1.6';
 async function verify(rollback){
  const request={operation:'verify',mode:'transaction',base,change,rollback,target,strict:true};
  ctx.response=null;
  await ctx.onmessage({data:{mode:rollback?8:7,base,change,network:'',strict:true,target:rollback?target+'\n'+rollback:target}});
  const nativeResult=spawnSync(native,['review','-'],{env:{},timeout:20000,maxBuffer:16777216,input:JSON.stringify(request)});
  check(!nativeResult.error&&nativeResult.status===0,'RUST_REJECTED');
  const tx=JSON.parse(nativeResult.stdout);
  check(isDeepStrictEqual(tx,ctx.response),'ENGINE_DISAGREEMENT');
  check(tx.status==='PASS'&&tx.rollback_gate.verified&&tx.change_report.coverage_gaps===0&&
   tx.change_report.finding_count===0&&['READY_FOR_REVIEW','REVIEW'].includes(tx.change_report.decision),'RISK_BLOCK');
  return tx;
 }
 const tx=await verify();
 check(await boundRecovery(tx,base,change)&&!combinedConstraint(tx),'ROLLBACK_BLOCK');
 const undo=inverseLines(rows,tx.generated_rollback.script).join('\n');
 const explicit=await verify(undo);
 check(explicit.manual_rollback.matches_baseline===true&&explicit.change_report.sha256.rollback===hash(undo),'ROLLBACK_BLOCK');
 return {undo,baseline:hash(base),decision:tx.change_report.decision,
  risks:tx.change_report.factors.map(({code,reason})=>({code,reason}))};
}
