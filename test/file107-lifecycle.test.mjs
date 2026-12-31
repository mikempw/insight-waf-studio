import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {fileScope107,fileTarget107,combinedTarget} from './module106-grant.mjs';
import {detachedLifecycleProgram,detachedLifecycleScope} from './detached107-lifecycle.mjs';
import {remedyCases} from './remedy107.mjs';
import {readFileSync} from 'node:fs';
const sha=s=>createHash('sha256').update(s).digest('hex');
const references=['asm,ltm','apm,ltm'].map((modules,i)=>({
 name:'F5BIGIP'+(i+1),modules,target:sha('target'+i),boot:sha('boot'+i),point:sha('point'+i),
 config:sha('config'+i),running:sha('running'+i),saved:sha('saved'+i)
}));
const receipt=JSON.parse(readFileSync(new URL('../evidence/remedy-107-exact.json',import.meta.url)));
for(const side of ['1','2'])for(const [family,id] of [['rule','rule-detached'],['template','template-action']]){
 test('isolated file lifecycle binds '+family+' on copy '+side+' to the exact paired declaration',()=>{
  const ref={...references[+side-1],boot:sha('boot'),config:sha('config'),point:sha('point'),disposableCopy:true};
  const step=family+'-lifecycle',scope=detachedLifecycleScope(family);
  const grant={scope:'workflow94',references,moduleTrial:ref,disposableCopies:false,deploymentEnabled:false,
   wizardFixture:fileScope107(side,step,ref,scope)};
  assert.deepEqual(fileTarget107(grant,side,step,scope),ref);
  assert.throws(()=>combinedTarget(grant,side,step,scope));
  for(const edit of [{deploymentEnabled:true},{moduleWorker:{}},{cleanup:{}},{platformTrial:{}},
   {disposableCopies:true},{moduleTrial:references[+side-1]}])
   assert.throws(()=>fileTarget107({...grant,...edit},side,step,scope));
  for(const edit of [{boot:references[0].boot},{config:references[1].config},{point:references[0].point},
    {modules:'apm,asm,ltm'},{saved:sha('different')},{disposableCopy:false}]){
   const moduleTrial={...ref,...edit};
   assert.throws(()=>fileTarget107({...grant,moduleTrial,wizardFixture:fileScope107(side,step,moduleTrial,scope)},side,step,scope));
  }
  const program=detachedLifecycleProgram(ref,family);
  const bytes=Object.fromEntries(remedyCases().declarations)[id];
  assert.ok(receipt.results.every(r=>r.checks.find(c=>c.id===id).merge==='ACCEPTED'));
  assert.equal(Buffer.from(program.match(/^payload=(.*)$/m)[1],'base64').toString(),bytes);
  assert.ok(program.includes("create='"+sha(bytes)+"'"));
  assert.doesNotMatch(program,/save sys config|modify sys provision|create ltm rule|create sys application template/);
  const order=['load sys config verify merge file','guard_submission "$create"','load sys config merge file',
   'echo READBACK','echo INVERSE_VALIDATED','phase=DELETE','echo RESTORED'];
  let pos=-1;
  for(const marker of order){
   const at=program.indexOf(marker,pos+1);assert.ok(at>pos,marker);pos=at;
  }
 });
}
