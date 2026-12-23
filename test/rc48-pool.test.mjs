import {test} from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import assert from 'node:assert/strict';
import observations from './rc48-pool.json' with {type:'json'};

test('pool lab recovery never grants deployment authority',()=>{
 assert.equal(observations.length,1);
 const [record]=observations;
 assert.equal(record.productionApproved,false);
 assert.equal(record.build,'17.5.1.6/0.0.25');
 assert.equal(record.modules,'asm,ltm');
 assert.deepEqual(record.steps,['CREATED','VALIDATED','MODIFIED','INVERSE','RECONCILED','RECOVERED','PREFIX_REJECTED','PREFIX_RESTORED','RESTORED']);
});

test('browser worker emits only the two explicit pool markers on the supported release',async()=>{
 let result;
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 for(const [old,next,target,allowed] of [
  ['maintenance_off','maintenance_on','17.5.1.6',true],
  ['maintenance_on','maintenance_off','17.5.1.6',true],
  ['private','maintenance_on','17.5.1.6',false],
  ['maintenance_off','maintenance_on','17.1.0',false],
  [null,'maintenance_on','17.5.1.6',false]
 ]){
  result=null;
  await ctx.onmessage({data:{mode:7,strict:true,network:'',target,
   base:'ltm pool /Common/rc48_pool { '+(old?'description '+old:'')+' }\n',
   change:'modify ltm pool /Common/rc48_pool description '+next+'\n'}});
  assert.ok(result);
  assert.equal(result.rollback_gate?.verified===true,allowed);
  if(allowed)assert.equal(result.generated_rollback.script,'modify ltm pool /Common/rc48_pool description '+old+'\n');
  else assert.ok(!result.generated_rollback?.script);
 }
});
