import {test} from 'node:test';
import assert from 'node:assert/strict';
import {openJournal} from '../lib/execution-journal.mjs';
import {poolSession} from '../lib/pool-session.mjs';
import {rehearse} from '../lib/rehearsal.mjs';

const plan={requestId:'pool-test',author:'maker',target:'ve-test',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:2,
 baseline:'1'.repeat(64),expected:'2'.repeat(64),profile:'3'.repeat(64),postProfile:'4'.repeat(64),
 proposal:'5'.repeat(64),inverse:'6'.repeat(64),servicePlan:'7'.repeat(64),adapter:'8'.repeat(64)};
function setup(t,mode,wrap=(_,result)=>result){
 const clock=()=>500;
 const journal=openJournal(':memory:',{clock});
 t.after(()=>journal.close());
 const scope=journal.approve(plan,'reviewer',1000);
 const receipt={...plan,scope,fullBaseline:plan.baseline,at:400,expires:900,strict:true,
  state:'verified',native:'NATIVE_PASS',risk:'READY_FOR_REVIEW',agreement:'BOTH_PASS',
  unchanged:true,rollback:true,unresolved:0,rehearsed:true,validationOnly:true,
  reviewRequired:false,deploymentApproved:false};
 let edited=false;
 const calls=[];
 const session=poolSession(plan,{
  async inspect(){
   calls.push('inspect');
   return wrap(edited?'editedInspect':'inspect',{running:edited?plan.expected:plan.baseline,
    profile:edited&&mode!=='drift'?plan.postProfile:plan.profile,ha:'Standalone',
    active:true,ready:true,settled:!(edited&&mode==='unsettled'),version:plan.version,build:plan.build});
  },
  async probe(phase){
   calls.push(phase);
   if(mode==='unavailable'&&phase==='changed')throw Error('private transport error');
   const ok=mode!==phase;
   return wrap(phase,{status:ok?'PASS':'FAIL',servicePlan:plan.servicePlan,required:2,passed:ok?2:1,failedAttempts:ok?0:1});
  },
  async apply(expected,change){
   calls.push(['apply',expected,change]);
   edited=mode!=='rejected';
   if(mode==='lost')throw Error('private transport error');
   return wrap('apply',{status:edited?'CONFIRMED':'REJECTED'});
  },
  async inverse(expected,change){
   calls.push(['inverse',expected,change]);
   edited=false;
   if(mode==='lostInverse')throw Error('private transport error');
   return wrap('inverse',{status:'CONFIRMED'});
  }
 },{journal});
 return {plan,journal,session,receipt,clock,calls};
}
test('MCP dispatcher and journal agree on success, recovery, cancellation and quarantine',async t=>{
 for(const [mode,status] of Object.entries({normal:'REHEARSED',lost:'RECOVERED_FAILURE',
   lostInverse:'RECOVERED_FAILURE',changed:'RECOVERED_FAILURE',unavailable:'RECOVERED_FAILURE',
   rejected:'RECOVERED_FAILURE',baseline:'CANCELLED',restored:'QUARANTINED',
   drift:'QUARANTINED',unsettled:'QUARANTINED'})){
  const job=setup(t,mode);
  const result=await rehearse(job);
  assert.equal(result.status,status,mode);
  assert.equal(result.deploymentEnabled,false);
  const edits=job.calls.filter(Array.isArray);
  const expected=mode==='baseline'?[]:[['apply',plan.baseline,plan.proposal]];
  if(!['baseline','drift','unsettled','rejected'].includes(mode))expected.push(['inverse',plan.expected,plan.inverse]);
  assert.deepEqual(edits,expected,mode);
  const before=job.calls.length;
  await assert.rejects(rehearse(job));
  assert.equal(job.calls.length,before);
 }
});
test('only exact scoped tool inputs reach transport, including the approved inverse',async t=>{
 const {session:{call,scope},calls,journal}=setup(t);
 journal.begin(plan);
 const send=(op,seq,extra={})=>call('bigip_lab_pool_'+op,{scope,seq,...extra});
 for(const extra of [{phase:'changed'},{phase:'baseline',host:'elsewhere'},{phase:'baseline',scope:'other'},
  {phase:'baseline',seq:'1'},{phase:'baseline',seq:2}]){
  await assert.rejects(send('probe',1,extra));
 }
 await assert.rejects(send('inspect',1));
 assert.deepEqual(calls,[]);
 const initial=send('probe',1,{phase:'baseline'});
 await assert.rejects(send('inspect',2));
 await initial;
 await send('inspect',2);
 const edit={expected:plan.baseline,change:plan.proposal};
 for(const patch of [{expected:plan.expected},{change:plan.inverse},{body:'not allowed'},{seq:1}]){
  await assert.rejects(send('apply',3,{...edit,...patch}));
 }
 assert.deepEqual(calls,['baseline','inspect']);
 journal.record(scope,'APPLYING');
 await send('apply',3,edit);
 await assert.rejects(send('apply',4,edit));
 await send('inspect',4);
 await assert.rejects(send('inspect',5));
 await send('probe',5,{phase:'changed'});
 await send('inspect',6);
 await assert.rejects(send('inverse',7,edit));
 assert.deepEqual(calls.filter(Array.isArray),[['apply',plan.baseline,plan.proposal]]);
});
test('only plain, complete transport evidence can start a rehearsal',async t=>{
 let reads=0;
 for(const alter of [
  row=>({...row,error:'conflicting'}),
  row=>({...row,phase:'restored'}),
  row=>({...row,[Symbol('error')]:true}),
  row=>Object.defineProperty(row,'failedAttempts',{enumerable:false}),
  row=>Object.defineProperty(row,'status',{get(){reads++;return 'PASS'}}),
  row=>Object.assign(Object.create(null),row),
  row=>Object.assign(Object.create({status:'FAIL'}),row),
  row=>new Proxy(row,{}),
  row=>{delete row.passed;return row}
 ]){
  const job=setup(t,null,(phase,row)=>phase==='baseline'?alter(row):row);
  assert.equal((await rehearse(job)).status,'CANCELLED');
  assert.deepEqual(job.calls,['baseline']);
 }
 assert.equal(reads,0);
});
test('conflicting evidence never reports success and ambiguous writes are reconciled once',async t=>{
 for(const [phase,status,writes] of [
  ['inspect','CANCELLED',[]],
  ['apply','RECOVERED_FAILURE',['apply','inverse']],
  ['editedInspect','QUARANTINED',['apply']],
  ['changed','RECOVERED_FAILURE',['apply','inverse']],
  ['inverse','RECOVERED_FAILURE',['apply','inverse']],
  ['restored','QUARANTINED',['apply','inverse']]
 ]){
  const job=setup(t,null,(name,row)=>name===phase?{...row,isError:true}:row);
  const result=await rehearse(job);
  assert.equal(result.status,status,phase);
  assert.equal(result.deploymentEnabled,false);
  assert.deepEqual(job.calls.filter(Array.isArray).map(e=>e[0]),writes);
  if(phase==='apply'){
   assert.deepEqual(job.calls.map(c=>Array.isArray(c)?c[0]:c),
    ['baseline','inspect','apply','inspect','inspect','inverse','inspect','restored','inspect']);
  }
 }
});
test('plain frozen responses may include the matching ticket and identity',async t=>{
 let seq=0;
 const job=setup(t,null,(_,row)=>Object.freeze({...row,scope:job.session.scope,seq:++seq,
  target:plan.target,adapter:plan.adapter}));
 assert.equal((await rehearse(job)).status,'REHEARSED');
});
