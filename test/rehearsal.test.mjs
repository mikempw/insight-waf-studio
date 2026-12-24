import {test} from 'node:test';
import assert from 'node:assert/strict';
import {openJournal} from '../lib/execution-journal.mjs';
import {rehearse} from '../lib/rehearsal.mjs';

const plan={requestId:'test',author:'op',target:'ve',operation:'ltm.pool.modify',probeCount:1,postProfile:'9'.repeat(64),expected:'1'.repeat(64),
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',profile:'a'.repeat(64),
 baseline:'b'.repeat(64),proposal:'c'.repeat(64),inverse:'d'.repeat(64),
 servicePlan:'e'.repeat(64),adapter:'f'.repeat(64)};
function setup(t,mode){
 const clock=()=>1000;
 const journal=openJournal(':memory:',{clock});
 t.after(()=>journal.close());
 const scope=journal.approve(plan,'reviewer',5000);
 const receipt={...plan,scope,fullBaseline:plan.baseline,at:900,expires:6000,strict:true,
  state:'verified',native:'NATIVE_PASS',risk:'READY_FOR_REVIEW',agreement:'BOTH_PASS',
  unchanged:true,rollback:true,unresolved:0,rehearsed:true,validationOnly:true,
  reviewRequired:false,deploymentApproved:false,expected:'1'.repeat(64)};
 let running=plan.baseline;
 const calls=[];
 const session={labOnly:true,scope,async call(name,args){
  const op=name.replace(/^bigip_lab_pool_/,'');
  calls.push(op);
  const r={...plan,scope,seq:args.seq};
  if(op==='probe')return {...r,status:'PASS',failedAttempts:mode==='converged'&&args.phase==='changed'?1:0,required:1,passed:mode===args.phase?0:1};
  if(op==='inspect')return {...r,active:true,ready:true,settled:true,profile:running===plan.expected?plan.postProfile:plan.profile,
   running:mode==='drift'||mode==='unexpected'&&running!==plan.baseline?'2'.repeat(64):running};
  assert.equal(args.expected,running);
  if(op==='apply'){
   assert.equal(args.change,plan.proposal);
   if(mode!=='declined')running=receipt.expected;
   if(mode==='lost')throw Error();
  }else{
   assert.equal(op,'inverse');
   assert.equal(args.change,plan.inverse);
   if(mode!=='failedUndo')running=plan.baseline;
  }
  return {...r,status:'CONFIRMED'};
 }};
 return {plan,session,journal,clock,receipt,calls};
}
test('scope-bound MCP rehearsal consumes approval once and confirms service after inverse',async t=>{
 const job=setup(t);
 assert.equal((await rehearse(job)).status,'REHEARSED');
 assert.deepEqual(job.calls,['probe','inspect','apply','inspect','probe','inspect','inverse','inspect','probe','inspect']);
 await assert.rejects(rehearse(job));
});
test('failures do not retry uncertain writes or overwrite drift',async t=>{
 for(const [mode,status] of Object.entries({baseline:'CANCELLED',drift:'CANCELLED',changed:'RECOVERED_FAILURE',
  converged:'RECOVERED_FAILURE',declined:'RECOVERED_FAILURE',lost:'RECOVERED_FAILURE',unexpected:'QUARANTINED',
  failedUndo:'QUARANTINED',restored:'QUARANTINED'})){
  const job=setup(t,mode);
  const result=await rehearse(job);
  assert.equal(result.status,status,mode);
  assert.equal(result.deploymentEnabled,false);
  assert.equal(job.journal.history(result.scope).at(-1).event,status);
  assert.equal(job.journal.pending().length,status==='QUARANTINED'?1:0);
  assert.equal(job.calls.filter(s=>s==='apply').length,status==='CANCELLED'?0:1);
  if(['unexpected','declined'].includes(mode))assert.ok(!job.calls.includes('inverse'));
 }
});
test('every missing trusted evidence field blocks dispatch before device contact',async t=>{
 for(const key of ['scope','risk','native','agreement','strict','rollback','unresolved','expected',
  'profile','postProfile','proposal','inverse','fullBaseline','at','expires','validationOnly','reviewRequired','deploymentApproved']){
  const job=setup(t);
  delete job.receipt[key];
  await assert.rejects(rehearse(job),undefined,key);
  assert.equal(job.calls.length,0);
 }
});

test('post-image drift, a reduced probe set and stale approval never qualify a change',async t=>{
 const a=setup(t);
 a.receipt.expected='7'.repeat(64);
 await assert.rejects(rehearse(a));
 const b=setup(t), call=b.session.call;
 b.session.call=async(op,args)=>{
  const r=await call(op,args);
  if(r.running===plan.expected)r.profile=plan.profile;
  return r;
 };
 assert.equal((await rehearse(b)).status,'QUARANTINED');
 assert.equal(b.calls.includes('inverse'),false);
 const c=setup(t), probe=c.session.call;
 c.session.call=async(op,args)=>({...await probe(op,args),required:2,passed:2});
 assert.equal((await rehearse(c)).status,'CANCELLED');
 const d=setup(t);
 let step=0;
 d.clock=()=>++step===3?5000:1000;
 assert.equal((await rehearse(d)).status,'QUARANTINED');
 assert.ok(!d.calls.includes('apply'));
});

test('an invalid original assessment cannot become eligible by copying before dispatch',async t=>{
 for(const field of ['plan','receipt']){
  const job=setup(t);
  let reads=0;
  const invalid=Object.defineProperty({...job[field]},'target',{enumerable:true,get(){reads++;return plan.target}});
  await assert.rejects(rehearse({...job,[field]:invalid}));
  assert.equal(reads,0);
  assert.deepEqual(job.calls,[]);
  assert.equal(job.journal.approval(job.receipt.scope).consumed,false);
 }
});
