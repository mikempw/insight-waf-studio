import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {openJournal} from '../lib/execution-journal.mjs';
import {crashTrial} from './rc52-supervisor.mjs';

const plan={author:'operator',target:'sandbox',requestId:'recovery',ha:'Standalone',
 version:'17.5.1.6',build:'0.0.25',operation:'ltm.pool.modify',probeCount:16,
 ...Object.fromEntries(['baseline','expected','profile','postProfile','proposal','inverse','servicePlan','adapter']
  .map((key,i)=>[key,String(i+1).repeat(64)]))};

for(const fault of ['failed','timeout','miscount','drift','unsettled','restored']){
 test('controller death retains quarantine with probe fault '+fault,async t=>{
  const dir=mkdtempSync(join(tmpdir(),'supervisor-')),db=join(dir,'journal.sqlite');
  const journal=openJournal(db),at=Date.now(),expires=at+60000;
  t.after(()=>{journal.close();rmSync(dir,{recursive:true,force:true})});
  const scope=journal.approve(plan,'reviewer',expires);
  const receipt={...plan,scope,fullBaseline:plan.baseline,at,expires,strict:true,
   state:'verified',native:'NATIVE_PASS',risk:'READY_FOR_REVIEW',agreement:'BOTH_PASS',
   unchanged:true,rollback:true,unresolved:0,rehearsed:true,validationOnly:true,
   reviewRequired:false,deploymentApproved:false};
  let edited=false,probed=false;
  const events=[];
  const transport={
   inspect(){
    const view={running:edited?plan.expected:plan.baseline,profile:edited?plan.postProfile:plan.profile,
     ready:true,active:true,settled:true,version:plan.version,build:plan.build,ha:plan.ha};
    if(probed&&fault==='drift')view.running='a'.repeat(64);
    if(probed&&fault==='unsettled')view.settled=false;
    return view;
   },
   probe(phase){
    events.push(phase);
    const reply={status:'PASS',servicePlan:plan.servicePlan,required:16,passed:16,failedAttempts:0};
    if(phase==='changed'&&fault!=='restored'){
     probed=true;
     if(fault==='timeout')throw Error('service timeout');
     if(fault==='miscount')return {...reply,passed:15};
     return {...reply,status:'FAIL'};
    }
    if(phase==='restored'&&fault==='restored')return {...reply,failedAttempts:1};
    return reply;
   },
   apply(){events.push('apply');edited=true;return {status:'CONFIRMED'}},
   inverse(before,undo){
    assert.equal(before,plan.expected);
    assert.equal(undo,plan.inverse);
    events.push('inverse');edited=false;return {status:'CONFIRMED'};
   }
  };
  const unsafe=['drift','unsettled'].includes(fault);
  const trial=crashTrial({plan,receipt,journal},transport,db);
  await assert.rejects(trial,unsafe?assert.AssertionError:
   fault==='restored'?/Unconfirmed restored service probe/:/Unconfirmed changed service probe/);
  assert.deepEqual(events,['baseline','apply','changed',...(unsafe?[]:['inverse','restored'])]);
  assert.equal(edited,unsafe);
  assert.deepEqual(journal.pending(),[{scope,target:plan.target,state:'QUARANTINED'}]);
 });
}
