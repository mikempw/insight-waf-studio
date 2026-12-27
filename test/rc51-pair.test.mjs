import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {paired,requireMirrors} from './rc51-pair.mjs';
import live from './rc51-live.json' with {type:'json'};

test('HA tool rejects arbitrary operations, duplicate targets and invalid selectors before SSH',async()=>{
 const a=['root@192.0.2.1'],b=['root@192.0.2.2'];
 await assert.rejects(paired(a,b,'execute','1'));
 for(const step of ['mirror','mirrored','match'])await assert.rejects(paired(a,b,step,'1'));
 await assert.rejects(paired(a,a,'inspect','1'));
 await assert.rejects(paired(a,b,'service','0'));
});

test('matching sync state cannot compensate for a closed or mismatched mirror channel',()=>{
 const ok=['connected','connected'];
 requireMirrors([ok,ok]);
 for(const bad of [[],['connected'],[...ok,...ok,...ok],['closed','connected'],['connected','unknown']]){
  assert.throws(()=>requireMirrors([ok,bad]));
  assert.throws(()=>requireMirrors([bad,ok]));
 }
});

test('retained MCPD handoff restored both local inventories and client traffic',()=>{
 const {version,build,modules,steps}=live;
 assert.deepEqual([version,build,modules],['17.5.1.6','0.0.25','ltm']);
 assert.deepEqual(steps.map(x=>x.phase),
  ['empty','service','seedSync','before','priority','forwardSync','changed','handoff',
   'switched','inverse','reverseSync','restored','remove','cleanupSync','clean']);
 assert.deepEqual(steps.filter(x=>x.action!=='inspect').map(x=>x.action+x.which),
  ['service2','sync2','priority2','sync2','handoff2','inverse1','sync1','remove1','sync1']);
 for(const s of steps){
  assert.equal(s.deploymentEnabled,false);
  assert.equal(s.result,'OBSERVED');
  if(s.action==='inspect'){
   assert.equal(s.matched,true);
   assert.match(s.digest,/^[a-f0-9]{64}$/);
  }else if(['priority','inverse'].includes(s.action))assert.equal(s.exactDelta,true);
  else assert.equal(s.requested,true);
 }
 const [empty,before,changed,switched,restored,clean]=steps.filter(s=>s.action==='inspect');
 const blank=createHash('sha256').update('').digest('hex');
 assert.equal(empty.digest,blank);
 assert.equal(clean.digest,blank);
 assert.deepEqual(clean.local,[blank,blank]);
 assert.notEqual(before.digest,blank);
 assert.notEqual(before.digest,changed.digest);
 for(const s of [empty,before,changed])assert.deepEqual(s.roles,['standby','active']);
 for(const s of [switched,restored,clean])assert.deepEqual(s.roles,['active','standby']);
 for(const [left,right,backend] of [[before,restored,'A'],[changed,switched,'B']]){
  assert.equal(left.digest,right.digest);
  assert.deepEqual(left.local,right.local);
  assert.equal(left.local.length,2);
  for(const h of left.local)assert.match(h,/^[a-f0-9]{64}$/);
  for(const s of [left,right])assert.equal(s.samples,backend.repeat(16));
 }
 for(let i=0;i<2;i++)assert.notEqual(before.local[i],changed.local[i]);
});
