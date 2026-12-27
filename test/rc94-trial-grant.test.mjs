import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {validateTrialGrant} from '../lib/rc91-studio-policy.mjs';
const h=v=>createHash('sha256').update(v).digest('hex');
const binding={inventory:h('lab'),pair:[[h('ve1')],[h('ve2')]]};
const references=binding.pair.map(([target],i)=>({target,name:'F5BIGIP'+(i+1),
 modules:['asm,ltm','apm,ltm'][i],boot:h('boot'+i),config:h('config'+i),saved:h('saved'+i),
 running:h('running'+i),point:h('point'+i)}));
for(const scope of ['ha94','workflow94','waf94'])test('fixed attended scope '+scope+' cannot grant a production write or cross targets',()=>{
 const d={scope,schema:1,issued:100,expires:500,disposableCopies:scope==='ha94',code:h('revision'),
  service:'qa_origin/priority/5-15-5',deploymentEnabled:false,binding,references};
 if(scope==='waf94'){
  d.service='qa_guard/lifecycle/enabled-disabled-enabled';
  d.wizardFixture='f08a9cd181ce5d2f41fc7fa13940f97bfc8b7ce0d957b0abc79081a01466672d';
 }
 const verify=input=>validateTrialGrant(scope,input,binding,101);
 assert.equal(verify(d),d);
 if(scope==='waf94'){
  assert.throws(()=>verify({...d,service:'qa_origin/priority/5-15-5'}));
  assert.throws(()=>verify({...d,wizardFixture:h('another')}));
 }else assert.throws(()=>verify({...d,service:'qa_guard/lifecycle/enabled-disabled-enabled'}));
 for(const key of Object.keys(d)){
  const bad=structuredClone(d);
  delete bad[key];
  assert.throws(()=>verify(bad));
 }
 for(const patch of [{issued:102},{expires:101},{expires:2700101},{scope:'deployment'},
  {binding:{...binding,inventory:h('new')}},{disposableCopies:!d.disposableCopies},
  {references:[...references].reverse()},{deploymentEnabled:true},{code:''},{service:'*'}])
  assert.throws(()=>verify({...d,...patch}));
 for(const field of ['boot','point','config','target','name','modules']){
  const bad=structuredClone(d);
  bad.references[0][field]=bad.references[1][field];
  assert.throws(()=>verify(bad));
 }
});
