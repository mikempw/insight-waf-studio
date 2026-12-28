import {test} from 'node:test';
import assert from 'node:assert/strict';
import {moduleScope,moduleTarget,qualifiedProfile} from './module106-grant.mjs';

for(const side of ['1','2'])for(const step of ['module-provision','module-survey']){
 test('module copy '+side+' binds the '+step+' intent to one isolated disk and immutable origin',()=>{
  const fixtures='f'.repeat(64);
  const references=['asm,ltm','apm,ltm'].map((modules,i)=>({
   name:'F5BIGIP'+(i+1),modules,target:String(i).repeat(64),boot:'1'.repeat(64),point:'2'.repeat(64),
   config:'3'.repeat(64),running:'4'.repeat(64),saved:'5'.repeat(64)
  }));
  const original=references[+side-1];
  const ref={...original,boot:'6'.repeat(64),config:'7'.repeat(64),point:'8'.repeat(64),
   modules:step==='module-provision'?original.modules:qualifiedProfile,disposableCopy:true};
  const scope=moduleScope(side,step,ref,fixtures);
  const grant={scope:'workflow94',deploymentEnabled:false,disposableCopies:false,references,moduleTrial:ref,wizardFixture:scope};
  const verify=(item=grant)=>moduleTarget(item,side,step,fixtures);
  assert.deepEqual(verify(),ref);
  for(const patch of [{deploymentEnabled:true},{disposableCopies:true},{cleanup:{}},{platformTrial:{}},
    {scope:'wafcopy94'},{wizardFixture:'wrong'},{moduleTrial:original}])
   assert.throws(()=>verify({...grant,...patch}),/MODULE_SCOPE/);
  assert.throws(()=>moduleTarget(grant,side,'other',fixtures));
  assert.throws(()=>moduleTarget(grant,side==='1'?'2':'1',step,fixtures));
  assert.throws(()=>moduleTarget(grant,side,step,'0'.repeat(64)));
  for(const patch of [{disposableCopy:false},{config:original.config},{boot:original.boot},{point:original.point},
    {modules:'ltm'},{target:'9'.repeat(64)},{name:'other'},{fields:{}},...(step==='module-provision'?[{saved:'b'.repeat(64)}]:[])]){
   const changed={...ref,...patch};
   assert.throws(()=>verify({...grant,moduleTrial:changed,wizardFixture:moduleScope(side,step,changed,fixtures)}));
  }
 });
}
