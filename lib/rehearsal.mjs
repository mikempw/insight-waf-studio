// Internal standalone rehearsal only. The injected MCP session is pinned to
// the approved lab and owns its commands. There is no production mode.
import {matchesAssessment} from './approval-inbox.mjs';
import {readinessScope,plainRecord} from './rc47-readiness.mjs';

const digest=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
function requireCheck(value){if(!value)throw Error('Rehearsal evidence missing or inconsistent')}

export async function rehearse({plan,receipt,journal,session,clock=Date.now,holdpoint}){
 requireCheck(plainRecord(plan)&&plainRecord(receipt));
 const p=Object.freeze({...plan});
 const scope=readinessScope(p);
 const proof=Object.freeze({...receipt});
 requireCheck(scope&&session.labOnly===true&&session.scope===scope);
 const approval=journal.approval(scope);
 function fresh(){
  const now=clock();
  requireCheck(Number.isSafeInteger(now)&&Number.isSafeInteger(proof.at)&&proof.at>0&&
   Number.isSafeInteger(proof.expires)&&now<proof.expires&&now>=approval.at&&now-proof.at<600000&&approval.at>=proof.at&&now<approval.expires);
  return now;
 }
 requireCheck(approval?.purpose==='rehearsal'&&!approval.consumed&&
   matchesAssessment(p,proof,scope));
 const baselineStart=fresh();
 requireCheck(journal.begin(p,proof.at)===scope);
 let started=false,sequence=0;
 const record=event=>journal.record(scope,event);
 const call=async(op,extra={})=>{
  const seq=++sequence;
  const r=await session.call('bigip_lab_pool_'+op,{scope,seq,...extra});
  requireCheck(r?.scope===scope&&r.seq===seq&&r.target===p.target&&r.adapter===p.adapter);
  return r;
 };
 async function inspect(){
  const r=await call('inspect');
  requireCheck(r.settled===true&&r.active===true&&r.ready===true&&r.ha===p.ha&&
   r.version===p.version&&r.build===p.build&&r.profile===(r.running===p.expected?p.postProfile:p.profile)&&digest(r.running));
  return r.running;
 }
 async function probe(phase){
  const r=await call('probe',{phase});
  return r.servicePlan===p.servicePlan&&Number.isSafeInteger(r.required)&&r.required===p.probeCount&&
   r.failedAttempts===0&&r.passed===r.required&&r.status==='PASS';
 }
 // Discard a missing response. Reconciliation reads must prove a settled
 // state under the same exclusive session. Never retry an uncertain write.
 async function edit(op,expected,change){
  try{return (await call(op,{expected,change})).status==='CONFIRMED'}
  catch{return false}
 }
 function outcome(status){return {scope,status,deploymentEnabled:false}}
 try{
  requireCheck(await probe('baseline')&&await inspect()===p.baseline);
  // Bound the entire baseline measurement, inspection and dispatch window.
  // Once applied, deadlines must never prevent the approved inverse.
  const deadline=Math.min(proof.expires,proof.at+600000,baselineStart+30000);
  const inspected=fresh();
  requireCheck(inspected>=baselineStart&&inspected<deadline);
  journal.record(scope,'APPLYING',deadline);
  started=true;
  const dispatch=fresh();
  requireCheck(dispatch>=inspected&&dispatch<deadline);
  const confirmed=await edit('apply',p.baseline,p.proposal);
  const actual=await inspect();
  let healthy=false,restored=true;
  if(actual===proof.expected){
   record('APPLIED');
   if(confirmed){
    try{healthy=await probe('changed')}catch{healthy=false}
    if(healthy){
     record('PROBED');
     if(holdpoint){
      try{healthy=await holdpoint()===true}catch{healthy=false}
     }
    }
   }
   requireCheck(await inspect()===proof.expected);
   record('RESTORING');
   restored=await edit('inverse',proof.expected,p.inverse);
  }else{
   requireCheck(actual===p.baseline);
   record('RESTORING');
  }
  requireCheck(await inspect()===p.baseline);
  record('RESTORED');
  requireCheck(await probe('restored')&&await inspect()===p.baseline);
  const success=confirmed&&healthy&&restored;
  record(success?'VERIFIED':'RECOVERED_FAILURE');
  return outcome(success?'REHEARSED':'RECOVERED_FAILURE');
 }catch{
  const status=started?'QUARANTINED':'CANCELLED';
  record(status);
  return outcome(status);
 }
}
