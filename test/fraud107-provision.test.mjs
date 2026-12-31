import assert from 'node:assert/strict';
import test from 'node:test';
import {hash} from '../lib/live-verify.mjs';
import {fraudProgram,fraudFixture} from './module106-provision.mjs';
import {fraudScope,fraudTarget} from './module106-grant.mjs';

const references=['asm','apm'].map((m,i)=>({
 name:'F5BIGIP'+(i+1),modules:m+',ltm',target:hash('ve'+i),boot:hash('boot'+i),point:hash('pt'+i),
 saved:hash('saved'+i),running:hash('run'+i),config:hash('cfg'+i)
}));
for(const [i,original] of references.entries())for(const step of ['fraud-provision','fraud-restore']){
 test(original.name+' '+step+' binds exact disposable allocation, inverse and controls',()=>{
  const side=String(i+1),restore=step==='fraud-restore',m=i?'apm':'asm';
  const ref={...original,modules:restore?'fps,ltm':original.modules,disposableCopy:true,
   boot:hash('copy'),config:hash('disk'),point:hash('origin')};
  const body=fraudProgram(ref,step),fixture=fraudFixture(ref,step);
  const grant={scope:'workflow94',deploymentEnabled:false,disposableCopies:false,references,
   moduleTrial:ref,wizardFixture:fraudScope(side,step,ref,fixture)};
  assert.deepEqual(fraudTarget(grant,side,step,fixture),ref);
  for(const bad of [{disposableCopy:false},{boot:original.boot},{modules:'ltm'}])
   assert.throws(()=>fraudTarget({...grant,moduleTrial:{...ref,...bad}},side,step,fixture));
  assert.throws(()=>fraudProgram(original,step));
  assert.throws(()=>fraudProgram(ref,'provision'));
  const before=restore?'fps':m,after=restore?m:'fps';
  const pair=(a,b)=>"('modify sys provision "+a+" level none' 'modify sys provision "+b+" level nominal')";
  assert.equal(hash(body),fixture);
  assert.ok(body.includes('forward='+pair(before,after)+'\ninverse='+pair(after,before)));
  assert.equal(body.match(/^discard "/gm).length,3);
  assert.doesNotMatch(body,/save sys config|modify sys provision pem/);
 });
}
