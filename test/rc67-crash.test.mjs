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

for(const fault of ['journal-down','lost-before','lost-after','lost-inverse','lost-both','drift','unsettled','false-success','conflicting','inverse-not-applied']){
 test('crash supervisor never retries an ambiguous command - '+fault,async t=>{
  const dir=mkdtempSync(join(tmpdir(),'supervisor-')),db=join(dir,'journal.sqlite');
  const journal=openJournal(db),at=Date.now(),expires=at+60000;
  t.after(()=>{journal.close();rmSync(dir,{recursive:true,force:true})});
  const scope=journal.approve(plan,'reviewer',expires);
  const receipt={...plan,scope,fullBaseline:plan.baseline,at,expires,strict:true,
   state:'verified',native:'NATIVE_PASS',risk:'READY_FOR_REVIEW',agreement:'BOTH_PASS',
   unchanged:true,rollback:true,unresolved:0,rehearsed:true,validationOnly:true,
   reviewRequired:false,deploymentApproved:false};
  let edited=false;
  const events=[];
  const transport={
   inspect(){
    const view={running:edited?plan.expected:plan.baseline,profile:edited?plan.postProfile:plan.profile,
      ready:true,active:true,settled:true,version:plan.version,build:plan.build,ha:plan.ha};
    if(edited&&fault==='drift')view.profile='f'.repeat(64);
    if(edited&&fault==='unsettled')view.settled=false;
    return view;
   },
   probe(phase){
    events.push(phase);
    return {status:'PASS',required:16,passed:16,failedAttempts:0,servicePlan:plan.servicePlan};
   },
   apply(){
    events.push('apply');
    edited=!['lost-before','false-success'].includes(fault);
    if(fault==='conflicting')return {status:'CONFIRMED',error:true};
    if(['journal-down','lost-inverse','inverse-not-applied','false-success'].includes(fault))return {status:'CONFIRMED'};
    throw Error('lost reply');
   },
   inverse(before,undo){
    events.push('inverse');
    assert.equal(before,plan.expected);
    assert.equal(undo,plan.inverse);
    if(fault!=='inverse-not-applied')edited=false;
    if(['lost-both','lost-inverse','inverse-not-applied'].includes(fault))throw Error('lost reply');
    return {status:'CONFIRMED'};
   }
  };
  const observer=fault==='journal-down'?{pending(){
   if(edited)throw Error('Journal unavailable');
   return journal.pending();
  }}:journal;
  await assert.rejects(crashTrial({plan,receipt,journal:observer},transport,db));
  const blocked=['drift','unsettled'].includes(fault);
  const unchanged=['lost-before','false-success'].includes(fault);
  assert.deepEqual(events,['baseline','apply',...(blocked||unchanged?[]:['changed','inverse']),
   ...(blocked||fault==='inverse-not-applied'?[]:['restored'])]);
  assert.equal(edited,blocked||fault==='inverse-not-applied');
  assert.deepEqual(journal.pending(),[{scope,target:plan.target,state:'QUARANTINED'}]);
  assert.throws(()=>journal.begin(plan));
 });
}
