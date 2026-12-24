// In-memory practice for the last four steps. This entry point accepts no
// device session, journal, proof or approval from a caller. No network I/O.
import {createHash} from 'node:crypto';
import {rehearse} from './rehearsal.mjs';
import {openJournal} from './execution-journal.mjs';

const hash=s=>createHash('sha256').update('rc88-synthetic/'+s).digest('hex');
const check=ok=>{if(!ok)throw Error('Recovery exercise failed')};
async function exercise(profile,fault){
 const tag=s=>hash(profile+'/'+s);
 const plan={requestId:'exercise',author:'fixture-author',target:'fixture-'+profile,operation:'ltm.pool.modify',
  probeCount:16,version:'17.5.1.6',build:'0.0.25',ha:'Standalone',profile:tag('profile'),postProfile:tag('post'),
  baseline:tag('base'),expected:tag('edited'),proposal:tag('change'),inverse:tag('undo'),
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
  const session={labOnly:true,scope,async call(tool,args){
   const response={...plan,scope,seq:args.seq};
   check(scope===args.scope);
   switch(tool){
    case 'bigip_lab_pool_probe':
     probes.push(args.phase);
     return {...response,status:'PASS',failedAttempts:0,required:16,passed:fault===args.phase?15:16};
    case 'bigip_lab_pool_inspect':
     return {...response,ready:true,active:true,settled:true,running,
      profile:running===plan.expected?plan.postProfile:plan.profile};
    case 'bigip_lab_pool_apply':
     check(args.expected===running&&args.change===plan.proposal&&++applied===1);
     running=plan.expected;
     if(fault==='lost-reply')throw Error('Injected interruption');
     break;
    case 'bigip_lab_pool_inverse':
     check(args.expected===running&&args.change===plan.inverse&&++inverses===1);
     if(fault!=='stuck')running=plan.baseline;
     break;
    default:throw Error('Unknown rehearsal operation');
   }
   return {...response,status:'CONFIRMED'};
  }};
  const result=await rehearse({plan,receipt,journal,session,clock});
  const expected=fault==='none'?'REHEARSED':['stuck','restored'].includes(fault)?'QUARANTINED':'RECOVERED_FAILURE';
  check(result.status===expected&&!result.deploymentEnabled&&applied===1&&inverses===1&&
   (running===plan.baseline)===(fault!=='stuck')&&probes.includes('restored')===(fault!=='stuck'));
  return {profile,fault,outcome:result.status,applied,inverses,probes};
 }finally{journal.close()}
}

export async function sandboxDrill(){
 const exercises=[];
 for(const profile of ['asm-ltm','apm-ltm']){
  for(const fault of ['none','lost-reply','changed','stuck','restored']){
   exercises.push(await exercise(profile,fault));
  }
 }
 return {status:'HOLD',synthetic:true,exercises,deviceContacted:false,
  rollbackVerified:false,serviceRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false};
}
