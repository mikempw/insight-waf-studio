import test from 'node:test';
import assert from 'node:assert/strict';
import {openJournal} from '../lib/execution-journal.mjs';
import {poolSession} from '../lib/pool-session.mjs';
import {readinessScope} from '../lib/rc47-readiness.mjs';

const plan=Object.freeze({requestId:'rc88',author:'maker',target:'lab-ve',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:1,
 ...Object.fromEntries(['baseline','expected','profile','postProfile','proposal','inverse','servicePlan','adapter']
  .map((key,i)=>[key,String(i+1).repeat(64)]))});
const scope=readinessScope(plan);
const forward={scope,seq:3,expected:plan.baseline,change:plan.proposal};
const undo={scope,seq:7,expected:plan.expected,change:plan.inverse};

function setup(t){
 let edited=false,clock=()=>500;
 const journal=openJournal(':memory:',{clock:()=>clock()});
 t.after(()=>journal.close());
 const writes=[];
 const transport={
  probe:()=>({status:'PASS',required:1,passed:1,failedAttempts:0,servicePlan:plan.servicePlan}),
  inspect:()=>({version:plan.version,build:plan.build,ha:plan.ha,ready:true,active:true,settled:true,
    running:edited?plan.expected:plan.baseline,profile:edited?plan.postProfile:plan.profile}),
  apply(){writes.push('apply');edited=true;return {status:'CONFIRMED'}},
  inverse(){writes.push('inverse');edited=false;return {status:'CONFIRMED'}}
 };
 function create(input=plan){
  const session=poolSession(input,transport,{journal});
  return (op,args)=>session.call('bigip_lab_pool_'+op,args);
 }
 function start(){
  journal.approve(plan,'reviewer',60000);
  journal.begin(plan);
  journal.record(scope,'APPLYING',50000);
 }
 return {create,journal,writes,start,setClock:fn=>{clock=fn}};
}
async function prime(send){
 await send('probe',{scope,seq:1,phase:'baseline'});
 await send('inspect',{scope,seq:2});
}

test('a baseline collected without owning an active rehearsal cannot be reused after approval',async t=>{
 for(const state of ['absent','approved','between']){
  const {create,journal,writes}=setup(t),send=create();
  if(state!=='absent')journal.approve(plan,'reviewer',60000);
  await send('probe',{scope,seq:1,phase:'baseline'});
  if(state==='between')journal.begin(plan);
  await send('inspect',{scope,seq:2});
  if(state==='absent')journal.approve(plan,'reviewer',60000);
  if(state!=='between')journal.begin(plan);
  journal.record(scope,'APPLYING',50000);
  await assert.rejects(send('apply',forward));
  assert.deepEqual(writes,[]);
  const fresh=create();
  await prime(fresh);
  await fresh('apply',forward);
  assert.deepEqual(writes,['apply']);
 }
});

test('the complete probe-to-dispatch window remains fresh even across journal contention',async t=>{
 let mono=100;
 t.mock.method(performance,'now',()=>mono);
 for(const stage of ['before','claim','regression']){
  mono=100;
  const {create,writes,start,setClock}=setup(t),send=create();
  start();
  await prime(send);
  if(stage==='claim')setClock(()=>{mono=30100;return 500});
  else mono=stage==='before'?30100:99;
  await assert.rejects(send('apply',forward));
  assert.deepEqual(writes,[]);
 }
});

test('no accessor, proxy, inherited field or hidden property reaches a scoped MCP dispatch',async t=>{
 const {create,writes,start,journal}=setup(t);
 let reads=0;
 function invalid(record,key){
  const getter=Object.defineProperty({...record},key,{get(){reads++;return record[key]}});
  const hidden=Object.defineProperty({...record},key,{enumerable:false});
  const proxy=new Proxy({...record},{get(target,k){reads++;return target[k]}});
  const inherited=Object.assign(Object.create({deploymentEnabled:true}),record);
  return [getter,hidden,proxy,inherited];
 }
 for(const candidate of invalid(plan,'adapter'))assert.throws(()=>create(candidate));
 assert.throws(()=>create(Object.defineProperty({...plan},'unreviewed',{value:true})));
 const send=create();
 start();
 await prime(send);
 for(const args of invalid(forward,'change'))await assert.rejects(send('apply',args));
 assert.deepEqual(writes,[]);
 await send('apply',Object.freeze({...forward}));
 journal.record(scope,'APPLIED');
 await send('inspect',{scope,seq:4});
 await send('probe',{scope,seq:5,phase:'changed'});
 await send('inspect',{scope,seq:6});
 journal.record(scope,'RESTORING');
 for(const args of invalid(undo,'expected'))await assert.rejects(send('inverse',args));
 assert.deepEqual(writes,['apply']);
 await send('inverse',Object.freeze({...undo}));
 assert.equal(reads,0);
 assert.deepEqual(writes,['apply','inverse']);
});

test('a competing target alias stays locked and quarantine revokes even a fresh dispatch',async t=>{
 const {create,journal,start,writes}=setup(t),send=create();
 const alias={...plan,target:plan.target.toUpperCase(),requestId:'other'};
 start();
 journal.approve(alias,'reviewer',60000);
 await prime(send);
 assert.throws(()=>journal.begin(alias));
 journal.record(scope,'QUARANTINED');
 await assert.rejects(send('apply',forward));
 assert.throws(()=>journal.begin(alias));
 assert.deepEqual(writes,[]);
 assert.deepEqual(journal.pending(),[{scope,target:plan.target,state:'QUARANTINED'}]);
});

test('a forward deadline cannot stop the matching one-time inverse after a confirmed edit',async t=>{
 let mono=100;
 t.mock.method(performance,'now',()=>mono);
 const {create,journal,start,writes,setClock}=setup(t),send=create();
 start();
 await prime(send);
 mono+=29999;
 await send('apply',forward);
 journal.record(scope,'APPLIED');
 mono+=90000;
 setClock(()=>90000);
 await send('inspect',{scope,seq:4});
 await send('probe',{scope,seq:5,phase:'changed'});
 await send('inspect',{scope,seq:6});
 journal.record(scope,'RESTORING');
 await send('inverse',undo);
 await assert.rejects(send('inverse',undo));
 assert.deepEqual(writes,['apply','inverse']);
});
