// Read-only RC.50 service rehearsal. No commit, traffic or authorization claims.
import {isDeepStrictEqual as same} from 'node:util';
import {sha} from '../lib/rc88-saved-config.mjs';
import {change,undo,controllerUndo} from './rc49-service.mjs';
import {priority} from './rc32-live.mjs';
import {validatedProbe} from './rc91-transient-trial.mjs';
import {requireStable} from './rc91-local-admission.mjs';
import {diagnosticFields,storageReference,serviceProbe} from './rc91-maintenance.mjs';
const check=ok=>{if(!ok)throw Error('Service rehearsal incomplete')};
const setup=priority.map(line=>line.replace(/ tag 329[01] /,' '));
const stages=['setup','changed','inverse','cleanup'];
const batches=[setup,[...setup,change],[...setup,change,undo],[...setup,change,undo,...controllerUndo]];
const digest=sha(JSON.stringify(batches));
export function serviceScript(){
 const quote=line=>{
  check(/^(create|modify|delete) (net|ltm) [A-Za-z0-9. /:{}_-]+$/.test(line));
  return "'"+line+"'";
 };
 return 'IFS= read -r -t 10 expected || exit 69\n'+validatedProbe()+`
set -eo pipefail
unset LC_ALL
[[ "$mode" = PTY && "$first" = "$expected" ]] || exit 75
empty=$(tmsh -q -c 'cd /;list net vlan recursive;list net self recursive;list ltm node recursive;list ltm pool recursive;list ltm virtual recursive;list ltm virtual-address recursive')
[[ -z "$empty" ]] || exit 76
check_service(){
 [[ "$(snapshot)" = "$first" ]] || exit 77
 result=$(interactive_check "$@") || exit 78
 [[ "$(snapshot)" = "$first" ]] || exit 79
 case "$result" in CLEAN|INCONCLUSIVE|"REJECTED "01??????:3) echo "$result";; *) exit 80;; esac
}
`+batches.map(rows=>'check_service '+rows.map(quote).join(' ')).join('\n')+'\n';
}
function outcome(v){
 check(typeof v==='string'&&/^(VALIDATED_DISCARDED|INCONCLUSIVE|REJECTED 01[0-9a-fA-F]{6}:3)$/.test(v));
 return v;
}
export function parseService(stdout,snapshot){
 const lines=stdout.split('\n');
 check(lines.length===6&&lines.shift()==='PTY '+snapshot&&lines.pop()==='');
 return lines.map((line,i)=>{
  check(line!=='VALIDATED_DISCARDED');
  return [stages[i],outcome(line==='CLEAN'?'VALIDATED_DISCARDED':line)];
 });
}
export function verifyServiceCheck(r){
 diagnosticFields(r,['service','ssl']);
 check(r.purpose==='servicecheck'&&r.authorization==='STUDIO_OPERATOR'&&
  r.deviceWritesEnabled===false&&r.independentApprovalRequired===false&&r.checkpoint.capturedAt===1798295876219);
 check(Array.isArray(r.ssl)&&r.ssl.length===2);
 r.ssl.forEach(outcome);
 check(Array.isArray(r.service)&&r.service.length===2);
 for(const [i,b] of r.service.entries()){
  check(same(b,{modules:r.profiles[i].modules,digest,rows:stages.map((key,j)=>[key,outcome(b.rows[j][1])])}));
 }
 return r;
}
export async function serviceCheck(inspect,root,key){
 const first=inspect();
 const ref=storageReference(first,root,key,true);
 let last,ssl;
 const service=[];
 try{
  for(const [i,pair] of first.inputs.entries()){
   console.error('Checking service and inverse under validation-only',i);
   const report=await serviceProbe(pair,i===1);
   if(i===1)ssl=report.ssl;
   service.push({modules:pair[1].modules,digest,rows:parseService(report.stdout,pair[1].snapshot)});
  }
 }finally{
  last=inspect();
  const next=storageReference(last,root,key,true);
  requireStable(first,last);
  check(same(ref,next));
 }
 return verifyServiceCheck({...last.result,purpose:'servicecheck',started:first.result.started,
  authorization:'STUDIO_OPERATOR',deviceWritesEnabled:false,independentApprovalRequired:false,service,ssl});
}
