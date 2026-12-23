// Attended standalone lab only. The caller provides pinned SSH transport,
// never a proposal, device command or rollback script.
import {spawnSync} from 'node:child_process';
import {readFileSync,mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import assert from 'node:assert/strict';
const pool='ltm pool /Common/rc48_pool';
export function preflight(){
 const dir=mkdtempSync('/dev/shm/rc48-');
 try{
  function verified(base,proposal,inverse){
   writeFileSync(dir+'/base',base+'\n',{mode:0o600});
   const local=spawnSync('offline/bin/linux-x86_64/bigip-offline',
    ['transaction',dir+'/base','-','--strict','--target','17.5.1.6'],
    {input:proposal+'\n',encoding:'utf8',timeout:10000});
   assert.equal(local.status,0);
   const r=JSON.parse(local.stdout);
   assert.equal(r.status,'PASS');
   assert.equal(r.staged_count,1);
   assert.equal(r.rollback_gate.verified,true);
   assert.equal(r.generated_rollback.matches_baseline,true);
   assert.equal(r.generated_rollback.script,inverse+'\n');
   return [proposal,r.generated_rollback.script.trim()];
  }
  const create=verified('sys global-settings { hostname lab.example.invalid }',
   'create '+pool+' description maintenance_off','delete '+pool);
  const modify=verified(pool+' { description maintenance_off }',
   'modify '+pool+' description maintenance_on','modify '+pool+' description maintenance_off');
  return [...create,...modify];
 }finally{rmSync(dir,{recursive:true,force:true})}
}
export async function exercise(args){
 const commands=preflight().map(c=>"'"+c+"'").join(' ');
 const read=file=>readFileSync(new URL(file,import.meta.url),'utf8');
 const input=[...['probe','interactive','transport-probe'].map(f=>read('../offline/src/'+f+'.sh')),
  'steps=('+commands+')',read('./rc48-pool.sh')].join('\n').replaceAll('\r\n','\n');
 const cmd="/bin/bash -c '"+input.replaceAll("'","'\\''")+"'";
 const r=spawnSync('/usr/bin/ssh',[...args,cmd],{encoding:'utf8',timeout:180000,maxBuffer:4096,stdio:['ignore','pipe','inherit']});
 const [profile,...lines]=r.stdout.trim().split('\n');
 console.error('Pool rehearsal exit',r.status,lines.filter(l=>/^[A-Z_]+$/.test(l)));
 assert.equal(r.status,0);
 assert.match(profile,/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone( [a-f0-9]{64}){3}$/);
 assert.deepEqual(lines,['CREATED','VALIDATED','MODIFIED','INVERSE','RECONCILED','RECOVERED','PREFIX_REJECTED','PREFIX_RESTORED','RESTORED']);
 return {result:'OBSERVED',rows:[{build:'17.5.1.6/0.0.25',modules:'asm,ltm',fixture:'pool-description',steps:lines,productionApproved:false}]};
}
