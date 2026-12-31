// A browser supplies a proposal, never a verification result, inverse or target.
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {nativePath} from './plan-runtime.mjs';
import {isDeepStrictEqual} from 'node:util';
import {runInNewContext} from 'node:vm';
import {udpTrialScope} from './udp107-qualification.mjs';
import {requestTrialScope} from './request107-qualification.mjs';
import {pairedRows,pairedUndo,pairedState,requirePaired107} from './paired107.mjs';
import {requireProtectionInventory} from './protection107.mjs';
import {extendedRow,extendedUndo,extendedQualify} from './scoped-model106.mjs';
import {ruleBatch} from '../public/change-wizard.mjs';
import {boundRecovery,combinedConstraint} from '../public/rollback-evidence.mjs';
import {hash} from './live-verify.mjs';
import {waftReview} from './waft107-qualification.mjs';
import {ldapReview} from './ldap107-qualification.mjs';
import {signatureReview} from './wafsig107-qualification.mjs';
import {graphReview} from './wafgraph107-qualification.mjs';

export function requirePlan(ok,reason){if(!ok)throw Error(reason)}
const check=requirePlan;
const priority=/^modify ltm pool (\/[a-zA-Z0-9_-][\w.-]*(?:\/[a-zA-Z0-9_-][\w.-]*)+) members modify \{ (\/[a-zA-Z0-9_-][\w.-]*(?:\/[a-zA-Z0-9_-][\w.-]*)+):([1-9]\d{0,4}) \{ priority-group (0|[1-9]\d{0,4}) \} \}$/;
export function compileProposal(change){
 check(typeof change==='string'&&change.length>0&&change.length<=32000,'PROPOSAL');
 const lines=change.split('\n');
 check(lines.length<=32&&lines.every(l=>/^[a-zA-Z0-9_./:{} -]{1,1024}$/.test(l)),'UNSUPPORTED_SYNTAX');
 const paired=pairedRows(lines);
 if(paired)return paired;
 const extra=lines.map(extendedRow);
 if(extra.some(Boolean)){
  check(lines.length===1,'EXTENDED_SINGLE_OPERATION');
  return extra;
 }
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
 if(row.extension)return extendedUndo(row,cmd);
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
 if(['paired107','protection'].includes(rows[0]?.family)){
  const inverse=pairedUndo(rows);
  check(script===inverse.join('\n'),'UNSUPPORTED_INVERSE');
  return inverse;
 }
 const lines=script.trimEnd().split('\n');
 check(lines.length===rows.length&&rows.every(r=>lines.filter(l=>validInverse(r,l)).length===1),'UNSUPPORTED_INVERSE');
 return lines;
}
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
// The standalone VE reports this local-only group on simple IPv4 self IPs.
// Omit only that property in the offline model. HA state, other groups and
// additional ownership settings require separate review.
export function normalizeStandaloneSelf(raw,snapshot){
 if(typeof snapshot!=='string'||!/^17\.5\.1\.6 0\.0\.25 (?:nominal|minimum|dedicated) Standalone(?: [a-f0-9]{64}){3}$/.test(snapshot))
  return raw;
 return raw.replace(/^net self \/?Common\/[\w-][\w.-]* \{\n((?:    [^\n]*\n){3,4})\}$/gm,(block,body)=>{
  const fields=body.trimEnd().split('\n');
  if(new Set(fields.map(line=>line.trimStart().split(' ')[0])).size!==fields.length||
     fields.some(line=>!/^    (?:address [0-9.]+\/\d+|vlan \/?Common\/[\w-][\w.-]*|allow-service none|traffic-group \/?Common\/traffic-group-local-only)$/.test(line))||
     !fields.some(line=>line.startsWith('    address '))||!fields.some(line=>line.startsWith('    vlan ')))return block;
  return block.replace(/^    traffic-group \/?Common\/traffic-group-local-only\n/m,'');
 });
}
export async function qualifyTransaction(raw,change,snapshot){
 const projected=normalizeStandaloneSelf(raw,snapshot);
 const base=modelListing(projected);
 const rows=compileProposal(change);
 if(rows[0].family==='paired107'&&rows[0].id==='waft')return waftReview(rows,raw,snapshot);
 if(rows[0].family==='paired107'&&rows[0].id==='ldap')return ldapReview(rows,raw,snapshot);
 if(rows[0].family==='paired107'&&rows[0].id==='wafsig')return signatureReview(rows,raw,snapshot);
 if(rows[0].family==='paired107'&&rows[0].id==='wafgraph')return graphReview(rows,raw,snapshot);
 if(rows[0].family==='paired107'){
  requirePaired107(rows);
  pairedState(rows,raw,false);
  const undo=pairedUndo(rows).join('\n');
  return {undo,baseline:hash(raw),modeled:hash(raw),decision:'REVIEW',
   ...(rows[0].id==='udp'?{udpScope:udpTrialScope}:{}),
   ...(rows[0].id==='request'?{requestScope:requestTrialScope}:{}),
   risks:rows[0].id==='attach'?[{code:'FIXED_ATTACHMENT',reason:'Attaches one return-only HTTP_REQUEST rule to the isolated HTTP listener. Studio validates detachment against the actual changed state before retention. Rollback keeps the rule and the listener. TMOS may advance last-modified-time on this listener. Studio verifies all other configuration bytes.'}]:[{code:'SEPARATE_INVERSE',reason:rows[0].id==='udp'?
    'Creates a UDP listener on the existing isolated studio_client VLAN. Studio checks its generated LTM virtual server and virtual address and requires unchanged saved files. Rollback removes the listener and both generated objects while preserving the VLAN. DNS answers are outside this check.':rows[0].id==='request'?
    'Studio checks four declared objects and six generated customization objects for an unattached reject policy. It validates the four removal commands against the changed state. This does not verify user access or sessions.':rows[0].id==='link'?
    'Studio creates the datacenter and its detached link together. It must verify both objects and validate removal of the link before the datacenter against the resulting state. This does not test routing or DNS traffic.':rows[0].merge?
    'This fixed configuration file requires separate removal. Studio must verify the created object and validate its deletion against the changed state before retaining it.':
    'MCPD rejects combined creation and deletion. Both lab VEs restored this exact example in a separate transaction. Studio must confirm the generated objects and validate removal on the resulting state before retention.'}]};
 }
 if(rows[0].family==='protection'){
  requirePaired107(rows);
  requireProtectionInventory(rows[0],raw);
 }
 if(rows[0].extension){
  const undo=inverseLines(rows,extendedQualify(rows,raw).join('\n')).join('\n');
  return {undo,baseline:hash(raw),modeled:hash(raw),decision:'REVIEW',
   risks:[{code:'SCOPED_FIELDS',reason:'Only the selected fields and their inverse are modeled. Verify the actual service independently. This check does not test remote endpoints, TLS handshakes or URL filtering.'}]};
 }
 const ctx={atob,TextDecoder,TextEncoder,postMessage:r=>ctx.response=structuredClone(r)};
 runInNewContext(worker,ctx);
 const target='17.5.1.6';
 async function verify(rollback){
  const request={operation:'verify',mode:'transaction',base,change,rollback,target,strict:true};
  ctx.response=null;
  await ctx.onmessage({data:{mode:rollback?8:7,base,change,network:'',strict:true,target:rollback?target+'\n'+rollback:target}});
  const nativeResult=spawnSync(nativePath,['review','-'],{env:{},windowsHide:true,timeout:20000,maxBuffer:16777216,input:JSON.stringify(request)});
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
   ...(projected!==raw?[{code:'SELF_LOCAL_GROUP',
    reason:'Studio omitted the standalone local-only traffic group from the self IP model. Drift checks include the original setting. HA ownership has not been verified.'}]:[]),
   ...(/^    (dag-adjustment none|fwd-mode l3)$/m.test(raw)?[{code:'VLAN_DEFAULTS',
    reason:'The device uses the observed L3 VLAN defaults. Studio checks the original device state for drift. The offline model does not simulate packet distribution.'}]:[])]};
}
