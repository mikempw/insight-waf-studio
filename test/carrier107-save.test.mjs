import {hash} from '../lib/live-verify.mjs';
import {carrierScope} from './module106-grant.mjs';
import {carrierFixture} from './module106-provision.mjs';
import {saveScope,saveTarget,saveProgram} from './carrier107-save.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';

for(const side of ['1','2'])for(const restore of [true,false]){
 test('same-copy checkpoint on '+side+' requires its own '+(restore?'inverse':'forward')+' receipt',()=>{
  const references=['asm,ltm','apm,ltm'].map((modules,i)=>({
   modules,name:'F5BIGIP'+(i+1),target:hash('ve'+i),boot:hash('boot'+i),point:hash('p'+i),config:hash('c'+i),
   saved:hash('s'+i),running:hash('r'+i)}));
  const original=references[+side-1];
  const from={...original,modules:restore?'cgnat,ltm':original.modules,disposableCopy:true,
   boot:hash('trial'),point:hash('snap'),config:hash('disk')};
  const to={...from,modules:restore?original.modules:'cgnat,ltm',running:hash('after')};
  const step=restore?'carrier-restore':'carrier-provision';
  const prior={references,scope:'workflow94',code:hash('code'),moduleTrial:from,binding:{pair:references.map(r=>[r.target,hash(r.name)])},
   schema:1,service:'qa_origin/priority/5-15-5',disposableCopies:false,deploymentEnabled:false,issued:1000,expires:901000,
   wizardFixture:carrierScope(side,step,from,carrierFixture(from,step))};
  const digest=(a,b)=>hash('modify sys provision '+a.modules.split(',')[0]+' level none\nmodify sys provision '+b.modules.split(',')[0]+' level nominal');
  const raw=Buffer.from(JSON.stringify(prior)),receipt={at:5000,value:{result:'REQUESTED',prior:from.modules,requested:to.modules,
   version:'17.5.1.6',build:'0.0.25',forward:digest(from,to),inverse:digest(to,from),
   provisioningVerified:false,rollbackVerified:false,validatedAndDiscarded:3,productionApproved:false,deploymentEnabled:false}};
  const grant={...prior,issued:5100,moduleTrial:to,carrierRequest:hash(raw),wizardFixture:saveScope(side,to,hash(raw))};
  assert.deepEqual(saveTarget(grant,side,raw,Buffer.from(raw),receipt),to);
  for(const patch of [{forward:hash('bad')},{inverse:hash('bad')},{build:'other'},{rollbackVerified:true},{extra:1}])
   assert.throws(()=>saveTarget(grant,side,raw,raw,{...receipt,value:{...receipt.value,...patch}}));
  assert.throws(()=>saveProgram(original));
  const script=saveProgram(to);
  assert.equal(script.match(/tmsh -q save sys config/g).length,1);
  if(process.platform==='linux')assert.equal(spawnSync('bash',['-n'],{input:script}).status,0);
  for(const patch of [{boot:original.boot},{point:original.point},{saved:hash('drift')},{running:from.running},{config:original.config}]){
   const moduleTrial={...to,...patch};
   assert.throws(()=>saveTarget({...grant,moduleTrial,wizardFixture:saveScope(side,moduleTrial,hash(raw))},side,raw,raw,receipt));
  }
  assert.throws(()=>saveTarget(grant,side,raw,Buffer.alloc(0),receipt));
  assert.throws(()=>saveTarget(grant,side,raw,raw,{...receipt,at:grant.issued}));
 });
}
