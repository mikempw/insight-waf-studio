// Synthetic plans and an in-memory SQLite journal only.
import assert from 'node:assert/strict';
import test from 'node:test';
import {generateKeyPairSync} from 'node:crypto';
import {openJournal} from '../lib/execution-journal.mjs';
import {readinessScope} from '../lib/rc47-readiness.mjs';

const plan=Object.freeze({requestId:'journal-shape',target:'fixture-ve',author:'creator',
 operation:'ltm.pool.modify',version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:2,
 ...Object.fromEntries(['baseline','expected','profile','postProfile','proposal','inverse','servicePlan','adapter']
   .map((key,i)=>[key,String(i+1).repeat(64)]))});
const scope=readinessScope(plan);

for(const stage of ['approve','begin','reconcile']){
 test(stage+' rejects ambiguous original plans before reading accessors or entering a journal transaction',t=>{
  let reads=0,ticks=0;
  const journal=openJournal(':memory:',{
   clock:()=>{ticks++;return 500},
   recoveryKeys:{observer:generateKeyPairSync('ed25519').publicKey,reviewer:generateKeyPairSync('ed25519').publicKey}
  });
  t.after(()=>journal.close());
  if(stage!=='approve')assert.equal(journal.approve(plan,'peer',900),scope);
  if(stage==='reconcile'){
   assert.equal(journal.begin(plan),scope);
   journal.record(scope,'QUARANTINED');
   assert.deepEqual(journal.recoveryPlan(scope),plan);
  }
  const snapshot=()=>({ticks,approval:journal.approval(scope),pending:journal.pending(),
   events:journal.history(scope),challenge:journal.recoveryChallenge(scope)});
  const before=snapshot();
  const call=input=>stage==='approve'?journal.approve(input,'peer',900):
   stage==='begin'?journal.begin(input):journal.reconcile(input,{});
  const ambiguous=[
   Object.defineProperty({...plan},'deploymentEnabled',{value:true}),
   Object.defineProperty({...plan},Symbol('unreviewed'),{value:true}),
   Object.assign(Object.create(null),plan),
   Object.assign(Object.create({deploymentEnabled:true}),plan),
   new Proxy({...plan},{ownKeys(obj){reads++;return Reflect.ownKeys(obj)}}),
   ...Object.keys(plan).map(key=>Object.defineProperty({...plan},key,{get(){reads++;return plan[key]}}))
  ];
  for(const candidate of ambiguous){
   assert.equal(readinessScope(candidate),null);
   assert.throws(()=>call(candidate),/Unsupported rehearsal plan/);
   assert.equal(reads,0);
   assert.deepEqual(snapshot(),before);
  }
  if(stage==='reconcile'){
   assert.throws(()=>call(plan),/Recovery evidence/);
   assert.deepEqual(journal.recoveryPlan(scope),plan);
   assert.deepEqual(journal.pending(),before.pending);
  }else assert.equal(call(plan),scope);
 });
}
