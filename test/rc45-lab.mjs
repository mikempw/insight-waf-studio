// Attended fixed fixtures only. No customer input or executable plan over MCP.
import {spawnSync} from 'node:child_process';
import {readFileSync,mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import assert from 'node:assert/strict';
export const forward=[
 'create ltm node /Common/rc45_node address 192.0.2.81',
 'create ltm pool /Common/rc45_pool members add { /Common/rc45_node:8443 { } }'
];
export const reverse=['delete ltm pool /Common/rc45_pool','delete ltm node /Common/rc45_node'];
export function rehearse(args,script){
 const dir=mkdtempSync('/dev/shm/rc45-');
 try{
  writeFileSync(dir+'/base','sys global-settings { hostname lab.example.invalid }\n',{mode:0o600});
  for(let n=1;n<=forward.length;n++){
   const local=spawnSync('offline/bin/linux-x86_64/bigip-offline',
    ['transaction',dir+'/base','-','--strict','--target','17.5.1.6'],
    {input:forward.slice(0,n).join('\n'),encoding:'utf8',timeout:10000});
   assert.equal(local.status,0);
   const r=JSON.parse(local.stdout);
   assert.equal(r.status,'PASS');
   assert.equal(r.staged_count,n);
   assert.equal(r.rollback_gate.verified,true);
   assert.equal(r.generated_rollback.matches_baseline,true);
   assert.equal(r.generated_rollback.script,reverse.slice(-n).join('\n')+'\n');
  }
 }finally{rmSync(dir,{recursive:true,force:true})}
 const commands=[...forward,...reverse].map(c=>"'"+c+"'").join(' ');
 const input=(script+'\nsteps=('+commands+')\n'+readFileSync(new URL('./rc45-lab.sh',import.meta.url),'utf8')).replaceAll('\r\n','\n');
 const quoted="'"+input.replaceAll("'","'\\''")+"'";
 const r=spawnSync('/usr/bin/ssh',[...args,'/bin/bash -c '+quoted],{encoding:'utf8',timeout:120000,maxBuffer:4096,stdio:['pipe','pipe','inherit']});
 const [profile,...lines]=r.stdout.trim().split('\n');
 console.error('Lab exit',r.status,lines.filter(l=>/^[A-Z_]+( [0-9a-f]{8})?$/.test(l)));
 assert.match(profile,/^PTY 17\.5\.1\.6 0\.0\.25 (nominal|minimum|dedicated) Standalone( [a-f0-9]{64}){3}$/);
 assert.equal(r.status,0);
 assert.deepEqual(lines.slice(1),['CORRECTED','FORWARD','COMBINED','APPLIED','INVERSE','RESTORED']);
 assert.match(lines[0],/^DUPLICATE [0-9a-f]{8}$/);
 return {result:'OBSERVED',duplicate:lines[0].split(' ')[1],steps:lines.slice(1),productionApproved:false};
}
