import assert from 'node:assert/strict';
import test from 'node:test';
import {hash} from '../lib/live-verify.mjs';
import {carrierProgram,carrierFixture} from './module106-provision.mjs';
import {carrierScope,carrierTarget} from './module106-grant.mjs';

const references=['asm','apm'].map((m,i)=>({
 name:'F5BIGIP'+(i+1),modules:m+',ltm',target:hash('ve'+i),boot:hash('boot'+i),point:hash('pt'+i),
 saved:hash('saved'+i),running:hash('run'+i),config:hash('cfg'+i)
}));
for(const [i,original] of references.entries())for(const step of ['carrier-provision','carrier-restore']){
 test(original.name+' '+step+' binds exact disposable allocation, inverse and controls',()=>{
  const side=String(i+1),restore=step==='carrier-restore',m=i?'apm':'asm';
  const ref={...original,modules:restore?'cgnat,ltm':original.modules,disposableCopy:true,
   boot:hash('copy'),config:hash('disk'),point:hash('origin')};
  const body=carrierProgram(ref,step),fixture=carrierFixture(ref,step);
  const grant={scope:'workflow94',deploymentEnabled:false,disposableCopies:false,references,
   moduleTrial:ref,wizardFixture:carrierScope(side,step,ref,fixture)};
  assert.deepEqual(carrierTarget(grant,side,step,fixture),ref);
  for(const bad of [{disposableCopy:false},{boot:original.boot},{modules:'ltm'}])
   assert.throws(()=>carrierTarget({...grant,moduleTrial:{...ref,...bad}},side,step,fixture));
  assert.throws(()=>carrierProgram(original,step));
  assert.throws(()=>carrierProgram(ref,'provision'));
  const before=restore?'cgnat':m,after=restore?m:'cgnat';
  const pair=(a,b)=>"('modify sys provision "+a+" level none' 'modify sys provision "+b+" level nominal')";
  assert.equal(hash(body),fixture);
  assert.ok(body.includes('forward='+pair(before,after)+'\ninverse='+pair(after,before)));
  assert.equal(body.match(/^discard "/gm).length,3);
  assert.doesNotMatch(body,/save sys config|modify sys provision pem/);
 });
}
