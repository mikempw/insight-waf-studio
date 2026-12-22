import {test} from 'node:test';
import {fork} from 'node:child_process';
import {mkdtempSync,rmSync,writeFileSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import assert from 'node:assert/strict';
import {openJournal} from '../lib/execution-journal.mjs';

function run(mode,dir,point){
 return new Promise((resolve,reject)=>{
  const child=fork(new URL('./rc52-crash-controller.mjs',import.meta.url),[mode,dir,point],
   {execArgv:[],stdio:['ignore','ignore','inherit','ipc']});
  let message,killed=false;
  const timer=setTimeout(()=>child.kill('SIGKILL'),20000);
  child.once('error',reject);
  child.once('message',data=>{
   message=data;
   if(mode==='run')killed=child.kill('SIGKILL');
  });
  child.once('close',(code,signal)=>{
   clearTimeout(timer);
   try{
    assert.ok(message,'Missing child observation at '+point);
    if(mode==='run'){
     assert.ok(killed);
     assert.equal(message.name,point);
     assert.ok(signal==='SIGKILL'||process.platform==='win32'&&code!==0);
    }else assert.equal(code,0);
    resolve(message);
   }catch(e){reject(e)}
  });
 });
}

const events=['APPROVED','STARTED','APPLYING','APPLIED','PROBED','RESTORING','RESTORED'];
for(const [point,stage,edits] of [
 ['baseline','STARTED',''],['beforeApply','APPLYING',''],['afterApply','APPLYING','A'],
 ['changed','APPLIED','A'],['holdpoint','PROBED','A'],['beforeInverse','RESTORING','A'],
 ['afterInverse','RESTORING','AI'],['restored','RESTORED','AI']
]){
 test('killed controller stays locked after restart at '+point,async t=>{
  const dir=mkdtempSync(join(tmpdir(),'rc52-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  writeFileSync(join(dir,'device'),'');
  const expected=events.slice(0,events.indexOf(stage)+1);
  const dead=await run('run',dir,point);
  assert.deepEqual(dead.history,expected);
  assert.equal(dead.edits,edits);
  const restarted=await run('restart',dir,point);
  assert.deepEqual(restarted,{history:[...expected,'QUARANTINED'],edits});
  const journal=openJournal(join(dir,'controller.sqlite'));
  try{
   const pending=journal.pending();
   assert.equal(pending.length,1);
   assert.equal(pending[0].state,'QUARANTINED');
   assert.deepEqual(journal.history(pending[0].scope).map(row=>row.event),restarted.history);
   assert.equal(readFileSync(join(dir,'device'),'utf8'),edits);
  }finally{journal.close()}
 });
}
