import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {combinedScope,combinedTarget} from './module106-grant.mjs';
import {detachedLifecycleScope} from './detached107-lifecycle.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const references=['asm,ltm','apm,ltm'].map((modules,i)=>({
 name:'F5BIGIP'+(i+1),modules,target:sha('target'+i),boot:sha('boot'+i),point:sha('point'+i),
 config:sha('config'+i),running:sha('running'+i),saved:sha('saved'+i)
}));
for(const side of ['1','2'])for(const family of ['app','dos','linked']){
 test('a '+family+' lifecycle cannot borrow another fixture, boot or target, side '+side,()=>{
  const ref={...references[+side-1],modules:'apm,asm,ltm',boot:sha('boot'),config:sha('config'),
   point:sha('point'),disposableCopy:true};
  const step=family+'-lifecycle',scope=detachedLifecycleScope(family);
  const grant={scope:'workflow94',references,moduleTrial:ref,disposableCopies:false,deploymentEnabled:false,
   wizardFixture:combinedScope(side,step,ref,scope)};
  assert.deepEqual(combinedTarget(grant,side,step,scope),ref);
  for(const other of ['combined-survey','cache-lifecycle','resolver-lifecycle','app-lifecycle','dos-lifecycle','linked-lifecycle','custom-lifecycle']){
   if(other!==step)assert.throws(()=>combinedTarget(grant,side,other,scope));
  }
  assert.throws(()=>combinedTarget(grant,side,step,detachedLifecycleScope(family==='app'?'dos':'app')));
  assert.throws(()=>combinedTarget(grant,side==='1'?'2':'1',step,scope));
  for(const edit of [{deploymentEnabled:true},{moduleWorker:{}},{cleanup:{}},{platformTrial:{}},
   {disposableCopies:true},{moduleTrial:references[+side-1]}])
   assert.throws(()=>combinedTarget({...grant,...edit},side,step,scope));
  for(const field of ['boot','point','config','running','saved','target','modules','name','disposableCopy']){
   const moduleTrial={...ref,[field]:sha('different')};
   assert.throws(()=>combinedTarget({...grant,moduleTrial},side,step,scope));
  }
 });
}
