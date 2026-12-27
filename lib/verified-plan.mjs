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
 if(row.task==='TLS profile'){
  const start='modify '+row.key+' profiles ';
  if(cmd===start+'delete { /Common/clientssl }')return true;
  const replace=start+'replace-all-with { ';
  if(!cmd.startsWith(replace)||!cmd.endsWith(' }')||cmd.length>1024)return false;
  // Restoring an existing list is safe only for literal profile paths and
  // explicit contexts. Never insert arbitrary properties from the device.
  const items=cmd.slice(replace.length,-2).split(' ');
  const seen=new Set();
  for(let i=0;i<items.length;){
   const path=items[i++];
   if(!/^\/[\w-][\w.-]*(?:\/[\w-][\w.-]*)+$/.test(path)||path==='/Common/clientssl'||seen.has(path))return false;
   seen.add(path);
   if(items[i++]!=='{')return false;
   if(items[i]==='context'){
    i++;
    if(!['clientside','serverside','all'].includes(items[i++]))return false;
   }
   if(items[i++]!=='}')return false;
  }
  return seen.size>0;
 }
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
// tmsh recursive reads return partition-relative paths, named ports and
// appliance-maintained identity metadata. Keep the original bytes for drift.
export function modelListing(text){
 const paths=new Set(['Common']);
 for(const m of text.matchAll(/^(?:ltm|net) (?:profile )?[\w-]+ (\/?)([\w.-]+)\//gm))paths.add(m[2]);
 let kind='';
 return text.split('\n').filter(line=>{
  if(!line.startsWith(' '))kind=line.split(' ').slice(0,2).join(' ');
  if(kind==='ltm virtual'&&/^    (?:(?:creation-time|last-modified-time) [0-9:.-]+|vs-index \d+)$/.test(line))return false;
  if(kind==='net vlan'){
   if(/^    if-index \d+$/.test(line))return false;
   // The isolated VE emits these two exact defaults on newly created L3
   // VLANs. Keep every nondefault value in the strict coverage check.
   if(line==='    dag-adjustment none'||line==='    fwd-mode l3')return false;
  }
  return true;
 }).map(line=>line.replace(/(^|[ \t])([\w.-]+)\//g,(m,space,path)=>paths.has(path)?space+'/'+path+'/':m)
  .replace(/:(pcsync-https|https|http|webcache)(?= \{|$)/g,(_,name)=>':'+({'pcsync-https':8443,https:443,http:80,webcache:8080})[name])).join('\n');
}
export async function qualifyTransaction(raw,change){
 const base=modelListing(raw);
 const rows=compileProposal(change);
 const ctx={atob,TextDecoder,TextEncoder,postMessage:r=>ctx.response=structuredClone(r)};
 runInNewContext(worker,ctx);
 const target='17.5.1.6';
 async function verify(rollback){
  const request={operation:'verify',mode:'transaction',base,change,rollback,target,strict:true};
  ctx.response=null;
  await ctx.onmessage({data:{mode:rollback?8:7,base,change,network:'',strict:true,target:rollback?target+'\n'+rollback:target}});
  const nativeResult=spawnSync(native,['review','-'],{env:{},timeout:20000,maxBuffer:16777216,input:JSON.stringify(request)});
  if(nativeResult.status!==0){
   const code=ctx.response?.coverage?.gaps?.[0]?.codes?.[0]??ctx.response?.findings?.[0]?.code;
   check(false,typeof code==='string'&&/^[A-Z_]{2,30}$/.test(code)?'RUST_'+code:'RUST_REJECTED');
  }
  check(!nativeResult.error,'RUST_REJECTED');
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
 return {undo,baseline:hash(raw),modeled:hash(base),decision:tx.change_report.decision,
  risks:[...tx.change_report.factors.map(({code,reason})=>({code,reason})),
   ...(/^    (dag-adjustment none|fwd-mode l3)$/m.test(raw)?[{code:'VLAN_DEFAULTS',
    reason:'The device uses the observed L3 VLAN defaults. Studio checks the original device state for drift. The offline model does not simulate packet distribution.'}]:[])]};
}
