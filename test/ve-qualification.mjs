// Attended MCP fixture only. Source-controlled test objects and no apply command.
import {spawn,spawnSync} from 'node:child_process';
import {createInterface} from 'node:readline';
import {createHash} from 'node:crypto';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {prepare} from '../public/change-wizard.mjs';
const {changes,holds}=prepare([
 {module:'ssl',task:'Create TLS virtual server',object:'/Common/studio_rc28_tls',value:'/Common/studio_rc28_pool',
   address:'198.51.100.20',port:'443',profile:'/Common/clientssl'},
 {module:'ltm',task:'Create node',object:'/Common/studio_rc28_node',value:'192.0.2.7'},
 {module:'ltm',task:'Create pool',object:'/Common/studio_rc28_pool',value:'/Common/studio_rc28_node',port:'8080'}
]);
const batch=changes.map(c=>c.command).join('\n');
const requireCheck=ok=>{if(!ok)throw Error('Qualification withheld')};
const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
function preflight(base){
 const dir=mkdtempSync('/dev/shm/studio-');
 try{
   writeFileSync(dir+'/baseline',base,{mode:0o600,flag:'wx'});
   const proc=spawnSync('offline/bin/linux-x86_64/bigip-offline',
     ['transaction',dir+'/baseline','-','--strict','--target','17.5.1.6'],{input:batch,encoding:'utf8'});
   const r=JSON.parse(proc.stdout);
   requireCheck(!holds.length&&r.status==='PASS'&&r.staged_count===3&&r.baseline_objects===1&&
     r.rollback_gate?.verified===true&&r.generated_rollback?.matches_baseline===true&&
     r.generated_rollback.script==='delete ltm virtual /Common/studio_rc28_tls\ndelete ltm pool /Common/studio_rc28_pool\ndelete ltm node /Common/studio_rc28_node\n'&&
     ['REVIEW','READY_FOR_REVIEW'].includes(r.change_report?.decision));
   return r.change_report.decision;
 }finally{rmSync(dir,{recursive:true,force:true})}
}
export async function qualify(args,script){
 const remote=script+`
[ "$mode" = PTY ] || exit 75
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
       risk=preflight(base);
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
