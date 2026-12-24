// In-memory practice for the last four steps. This entry point accepts no
// device session, journal, proof or approval from a caller. No network I/O.
import {PassThrough} from 'node:stream';
import {DatabaseSync} from 'node:sqlite';
import {openTrialSession} from './pool-trial-session.mjs';
import {servePoolTrialMcp} from './pool-mcp-service.mjs';
import {priorityAdapter,priorityDigests} from './pool-priority-adapter.mjs';
import {deploymentJournal} from './rc88-deployment-journal.mjs';
import {createHash} from 'node:crypto';
import {rehearse} from './rehearsal.mjs';
import {openJournal} from './execution-journal.mjs';

const hash=s=>createHash('sha256').update('rc88-synthetic/'+s).digest('hex');
const check=ok=>{if(!ok)throw Error('Recovery exercise failed')};
async function exercise(profile,fault){
 const tag=s=>hash(profile+'/'+s);
 const plan={requestId:'exercise',author:'fixture-author',target:'fixture-'+profile,operation:'ltm.pool.modify',
  probeCount:16,version:'17.5.1.6',build:'0.0.25',ha:'Standalone',profile:tag('profile'),postProfile:tag('post'),
  baseline:tag('base'),expected:tag('edited'),...priorityDigests,
  adapter:tag('simulator'),servicePlan:tag('traffic')};
 const clock=()=>1000,journal=openJournal(':memory:',{clock});
 try{
  const scope=journal.approve(plan,'fixture-reviewer',5000);
  const receipt={...plan,scope,fullBaseline:plan.baseline,at:900,expires:6000,strict:true,
   state:'verified',native:'NATIVE_PASS',risk:'READY_FOR_REVIEW',agreement:'BOTH_PASS',
   unchanged:true,rollback:true,unresolved:0,rehearsed:true,validationOnly:true,
   reviewRequired:false,deploymentApproved:false};
  let running=plan.baseline,applied=0,inverses=0;
  const probes=[];
  const epoch=tag('epoch'),expires=Date.now()+60000;
  const db=new DatabaseSync(':memory:');
  const ledger=deploymentJournal(db);
  const input=new PassThrough(),output=new PassThrough();
  let claimed=false,reads=0,priority=5;
  const authority={
   checkOriginal:(target,s,e)=>target===plan.target&&s===scope&&e===epoch&&Date.now()<expires,
   claimRehearsal(s,id,e,nonce){
    check(!claimed&&s===scope&&id===plan.requestId&&e===epoch&&nonce.length===64);
    check(journal.history(scope).at(-1).event==='APPLYING');
    claimed=true;
    return true;
   }
  };
  const device={
   inspect(q){
    reads++;
    return {...q,exclusive:true,ready:true,active:true,settled:true,license:'VERIFIED',
     ha:plan.ha,version:plan.version,build:plan.build,running,priority,
     profile:priority===15?plan.postProfile:plan.profile};
   },
   probe(q){
    probes.push(q.phase);
    return {...q,exclusive:true,responses:(priority===15?'B':'A').repeat(16),
     failedAttempts:fault===q.phase?1:0};
   },
   commitIfCurrent(tx){
    const {before,after,profile,postProfile,digest,command,...binding}=tx;
    const apply=tx.op==='apply';
    check(claimed&&Object.isFrozen(tx)&&tx.scope===scope&&tx.epoch===epoch&&running===before);
    check(ledger.status(scope)===(apply?'DISPATCHING':'RESTORING'));
    check(createHash('sha256').update(command).digest('hex')===digest);
    check(digest===(apply?plan.proposal:plan.inverse)&&priority===(apply?5:15));
    if(apply)check(++applied===1);
    else check(++inverses===1);
    if(apply&&fault==='no-change')throw Error('Injected refusal');
    if(!apply&&fault==='stuck')throw Error('Injected inverse failure');
    priority=apply?15:5;
    running=after;
    if((apply&&fault==='lost-reply')||(!apply&&fault==='lost-inverse'))throw Error('Injected interruption');
    return {...binding,before,after,profile,postProfile,digest,exclusive:true,
     atomic:true,settled:true,status:'CONFIRMED'};
   }
  };
  const adapter=priorityAdapter(plan,epoch,expires,device);
  const done=servePoolTrialMcp({input,output,plan,epoch,journal:ledger,authority,adapter});
  let session;
  try{
   session=await openTrialSession(plan,epoch,{stdin:input,stdout:output},journal);
   const result=await rehearse({plan,receipt,journal,session,clock});
   input.end();
   const service=await done;
   const expected=fault==='none'?'REHEARSED':['stuck','restored'].includes(fault)?'QUARANTINED':'RECOVERED_FAILURE';
   check(result.status===expected&&service===expected&&!result.deploymentEnabled&&applied===1&&inverses===(fault==='no-change'?0:1)&&
    (running===plan.baseline)===(fault!=='stuck')&&probes.includes('restored')===(fault!=='stuck'));
   check(ledger.status(scope)===(expected==='QUARANTINED'?'QUARANTINED':'RECOVERED'));
   return {profile,fault,outcome:result.status,service,applied,inverses,probes,reads,priority};
  }finally{
   session?.close();input.destroy();output.destroy();
   await done;
   db.close();
  }
 }finally{journal.close()}
}

export async function sandboxDrill(){
 const exercises=[];
 for(const profile of ['asm-ltm','apm-ltm']){
  for(const fault of ['none','lost-reply','changed','stuck','restored','no-change','lost-inverse']){
   exercises.push(await exercise(profile,fault));
  }
 }
 return {status:'HOLD',synthetic:true,exercises,deviceContacted:false,
  rollbackVerified:false,serviceRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false};
}
