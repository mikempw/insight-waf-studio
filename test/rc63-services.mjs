// Fixed lab inputs only. The plan includes no customer commands.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {priority,priority6} from './rc32-live.mjs';
import {dualUndo} from './rc29-network.mjs';
import {change,undo} from './rc49-service.mjs';

const ids=['v4-http','v4-tls','v6-http','v6-tls'];
const hashes=[
 '6ca1f1b9fc57c0cba9916df8fc57c3147a29e63e68ea4660ab059c232ad8cf59',
 '11ca4e4bb3cdb7c115705705363cace3474ac0125565533923a7b7201c9a7a2b',
 '97f84708a7a8d07f4aafb59a9468c8d7b799a53a6c92738a554ec730acdd06af',
 '0f54ef7f65bf6643f4a60bfd89d4b6429e53a476e47c63891d6e63c9a838e80f'
];
export function services(){
 return ids.flatMap((id,i)=>{
  const setup=(i<2?priority:priority6).map(c=>c.replace(/ tag 329[01] /,' '));
  if(i%2)setup[7]=setup[7].replace(/80 source/,'443 source').replace('} source-address-translation',
   '/Common/clientssl { context clientside } } persist replace-all-with { /Common/cookie { default yes } } source-address-translation');
  assert.equal(createHash('sha256').update(JSON.stringify([setup,dualUndo,change,undo])).digest('hex'),hashes[i]);
  return [[],[change],[change,undo]].flatMap((suffix,j)=>{
   const stage=['setup','edit','inverse'][j],commands=setup.concat(suffix);
   return [{id,stage,commands},{id,stage:stage+'-cleanup',commands:commands.concat(dualUndo)}];
  });
 });
}

export function modelServices(base,rows=services()){
 const dir=mkdtempSync('/dev/shm/rc63-');
 try{
  writeFileSync(dir+'/base',base,{mode:0o600,flag:'wx'});
  for(const {stage,commands,undo:recovery=dualUndo,manual} of rows){
   if(manual)writeFileSync(dir+'/undo',manual.join('\n')+'\n',{mode:0o600});
   const result=spawnSync('offline/bin/linux-x86_64/bigip-offline',
    ['transaction',dir+'/base','-','--strict','--target','17.5.1.6',...(manual?['--rollback',dir+'/undo']:[])],
    {input:commands.join('\n'),encoding:'utf8',timeout:15000});
   assert.equal(result.status,0);
   const r=JSON.parse(result.stdout);
   assert.equal(r.status,'PASS');
   assert.equal(r.baseline_objects,1);
   assert.equal(r.staged_count,commands.length);
   if(stage.endsWith('-cleanup')){
    assert.equal(r.change_report.decision,'NO_CHANGE');
    assert.deepEqual(r.changes,[]);
    assert.equal(r.rollback_gate.verified,false);
   }else{
    assert.ok((['residual','checkpoint'].includes(stage)?['REVIEW','READY_FOR_REVIEW']:['REVIEW']).includes(r.change_report.decision));
    if(manual)assert.equal(r.rollback_gate.source,'supplied');
    assert.equal(r.rollback_gate.verified,true);
    assert.equal(r.generated_rollback.matches_baseline,true);
    assert.equal(r.generated_rollback.script,recovery.join('\n')+'\n');
   }
  }
  return 'REVIEW';
 }finally{rmSync(dir,{recursive:true,force:true})}
}
