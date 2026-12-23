// Attended MCP fixture only. Source-controlled test objects and no apply command.
import {spawn,spawnSync} from 'node:child_process';
import {createInterface} from 'node:readline';
import {createHash} from 'node:crypto';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {dual,dualTls,dualUndo,isolated,recovery} from './rc29-network.mjs';
import {proveSequence,autoDual,autoTls} from './rc29-rehearsal.mjs';
import {commands} from './ltm-transaction.mjs';
import {prepare} from '../public/change-wizard.mjs';
const initial=[
 {module:'ssl',task:'Create TLS virtual server',object:'/Common/studio_rc28_tls',value:'/Common/studio_rc28_pool',
   address:'198.51.100.20',port:'443',profile:'/Common/clientssl'},
 {module:'ltm',task:'Create node',object:'/Common/studio_rc28_node',value:'192.0.2.7'},
 {module:'ltm',task:'Create pool',object:'/Common/studio_rc28_pool',value:'/Common/studio_rc28_node',port:'8080'}
];
const additional=[
 {module:'net',task:'Create tagged VLAN',object:'/Common/studio_rc28_vlan',value:'301'},
 {module:'ltm',task:'Node connection limit',object:'/Common/studio_rc28_node',value:'200'},
 {module:'ltm',task:'Pool monitor',object:'/Common/studio_rc28_pool',value:'/Common/tcp'},
 {module:'ltm',task:'Create virtual server',object:'/Common/studio_rc28_http',value:'/Common/studio_rc28_pool',
   address:'198.51.100.20',port:'80'},
 {module:'ltm',task:'Create pool',object:'/Common/studio_rc28_second',value:'/Common/studio_rc28_node',port:'8081'},
 {module:'ltm',task:'Virtual server pool',object:'/Common/studio_rc28_http',value:'/Common/studio_rc28_second'}
];
export function fixturePlan(extended){
 if(extended===autoDual||extended===autoTls)return {changes:extended.map(command=>({command})),holds:[]};
 if(extended==='dual-tls')return {changes:dualTls.map(command=>({command})),holds:[]};
 if(extended==='dual')return {changes:dual.map(command=>({command})),holds:[]};
 if(extended==='vlan')return {changes:[{command:isolated[0]}],holds:[]};
 if(extended==='isolated')return {changes:isolated.map(command=>({command})),holds:[]};
 if(extended==='https')return {changes:commands.map(command=>({command})),holds:[]};
 return prepare(extended?[...initial,...additional]:initial);
}

const requireCheck=ok=>{if(!ok)throw Error('Qualification withheld')};
const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
export function preflight(base,extended){
 const {changes,holds}=fixturePlan(extended);
 const batch=changes.map(c=>c.command).join('\n');
 const undo=[autoDual,autoTls,'dual','dual-tls'].includes(extended)?dualUndo.join('\n')+'\n':extended==='vlan'?recovery.at(-1)+'\n':extended==='isolated'?recovery.join('\n')+'\n':extended==='https'
   ?['ltm virtual /Common/qa_service','ltm pool /Common/qa_pool','ltm node /Common/qa_a','ltm node /Common/qa_b']
     .map(x=>'delete '+x+'\n').join('')
   :[
   ...(extended?['ltm virtual /Common/studio_rc28_http']:[]),
   'ltm virtual /Common/studio_rc28_tls','ltm pool /Common/studio_rc28_pool',
   ...(extended?['ltm pool /Common/studio_rc28_second']:[]),
   'ltm node /Common/studio_rc28_node',...(extended?['net vlan /Common/studio_rc28_vlan']:[])
 ].map(x=>'delete '+x+'\n').join('');
 const dir=mkdtempSync('/dev/shm/studio-');
 try{
   writeFileSync(dir+'/baseline',base,{mode:0o600,flag:'wx'});
   function run(input){
     const proc=spawnSync('offline/bin/linux-x86_64/bigip-offline',
       ['transaction',dir+'/baseline','-','--strict','--target','17.5.1.6'],{input,encoding:'utf8',timeout:15000});
     requireCheck(proc.status===0);
     return JSON.parse(proc.stdout);
   }
   if(extended===autoDual||extended===autoTls)proveSequence(run,extended);
   if(extended==='dual')proveSequence(run);
   if(extended==='dual-tls')proveSequence(run,dualTls);
   const r=run(batch);
   requireCheck(!holds.length&&r.status==='PASS'&&r.staged_count===changes.length&&r.baseline_objects===1&&
     r.rollback_gate?.verified===true&&r.generated_rollback?.matches_baseline===true&&
     r.generated_rollback.script===undo&&
     ['REVIEW','READY_FOR_REVIEW'].includes(r.change_report?.decision));
   return r.change_report.decision;
 }finally{rmSync(dir,{recursive:true,force:true})}
}
export async function qualify(args,script,extended=false){
 const {changes}=fixturePlan(extended);
 const remote=script+`
[ "$mode" = PTY ] || exit 75
${['isolated','vlan','dual','dual-tls'].includes(extended)?'networks=$(tmsh -q -c \'cd /; list net vlan recursive; list net self recursive; list net route recursive\' 2>/dev/null) && [ -z "$networks" ] || exit 76':''}
${extended===true?'vlans=$(tmsh -q list net vlan 2>/dev/null) && [ -z "$vlans" ] || exit 76':''}
scoped_ltm | base64 -w0 || exit 76
echo
IFS= read -r -t 30 gate && [ "$gate" = VALIDATE ] || exit 77
[ "$(snapshot)" = "$first" ] || exit 78
result=$(interactive_check ${changes.map(c=>quote(c.command)).join(' ')})
[ "$(snapshot)" = "$first" ] || exit 79
printf 'UNCHANGED %s\\n' "$result"
`;
 const child=spawn('/usr/bin/ssh',[...args,'/bin/bash -c '+quote(remote)],{stdio:['pipe','pipe','inherit'],timeout:90000});
 const ended=new Promise(resolve=>child.on('close',resolve));
 let state=0,risk,expected,result;
 try{
   for await(const line of createInterface({input:child.stdout})){
     if(state===0){
       const match=/^PTY 17\.5\.1\.6 0\.0\.25 (nominal|minimum|dedicated) Standalone [a-f0-9]{64} ([a-f0-9]{64}) [a-f0-9]{64}$/.exec(line);
       requireCheck(match);expected=match[2];
     }else if(state===1){
       requireCheck(line.length<=4096);
       const base=Buffer.from(line,'base64');
       requireCheck(createHash('sha256').update(base).digest('hex')===expected&&/^sys global-settings\s*\{\s*hostname [\w.-]+\s*\}\s*$/.test(base.toString()));
       risk=preflight(base,extended);
       child.stdin.end('VALIDATE\n');
     }else{
       requireCheck(state===2&&/^UNCHANGED (CLEAN|DISCARD|STAGE|SUBMIT|RESULT|NO_BATCH|INITIAL_PROMPT|QUIT|TRAILING|EXIT)$/.test(line));
       result=line.slice(10);
     }
     state++;
   }
   requireCheck(await ended===0&&state===3);
   return {result,risk,rollback:'MODEL_PASS',unchanged:true,proposalVerified:result==='CLEAN'};
 }finally{child.stdin.destroy();if(child.exitCode===null)child.kill()}
}
