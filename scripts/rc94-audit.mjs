// Replay a narrowly scoped sandbox disposition. Never release production
// holds or infer completion of either historical APPLYING transition.
import {isDeepStrictEqual as same} from 'node:util';
import {userInfo} from 'node:os';
import {sha,protectedFile} from '../lib/rc88-saved-config.mjs';
import {validateRecoveryDecision,readRecoveryDecision,readSandboxClosure} from '../lib/rc91-studio-policy.mjs';
import {verifyRehearsal} from '../test/rc94-live.mjs';
import {change,undo} from '../test/rc49-service.mjs';
const check=x=>{if(!x)throw Error('Sandbox closure evidence unavailable')};
const stages=['START','BEFORE','CHANGED','REVERTED'];
const digest=x=>sha(JSON.stringify(x));

export function verifyClosure(decision,closure,history,binding,now){
 const intent=digest(decision);
 check(Array.isArray(history)&&history.length===2&&closure.intent===intent&&
  closure.action==='RETIRE_UNVERIFIED_FOR_SANDBOX'&&closure.historicalRecoveryVerified===false&&
  closure.deploymentEnabled===false&&closure.confirmed===digest(decision.references.map(
   ({running,saved,boot,config,point})=>({running,saved,boot,config,point})))&&closure.evidence===digest(history)&&
  Number.isSafeInteger(closure.closed)&&closure.closed<=now);
 let at=decision.issued;
 const profiles=[];
 for(const [i,records] of history.entries()){
  check(same(Object.keys(records),['intent',...stages,'done']));
  const {result}=records.done;
  check(records.done.intent===intent);
  verifyRehearsal(result,i);
  validateRecoveryDecision(decision,binding,result.started);
  check(result.started>=at&&result.finished<decision.expires&&same(records.intent,{
    intent,reference:decision.references[i],started:result.started,change,undo,code:decision.code}));
  at=result.started;
  for(const phase of stages){
   const row=records[phase];
   check(row.intent===intent&&row.phase===phase&&Number.isSafeInteger(row.at)&&row.at>=at&&row.at<=result.finished);
   at=row.at;
  }
  at=result.finished;
  profiles.push(result.modules);
 }
 check(at<=closure.closed);
 return {scope:'qa_origin/priority/5-15-5',profiles,closed:closure.closed,activeSandboxHolds:0,
  historicalIncidents:2,historicalRecoveryVerified:false,committedRollbackVerified:true,
  liveServiceRecoveryVerified:true,managementRestored:true,deploymentEnabled:false};
}
export function sandboxClosure(binding){
 const closure=readSandboxClosure();
 if(!closure)return null;
 const decision=readRecoveryDecision(),intent=digest(decision);
 const root=userInfo().homedir+'/.local/state/insight-studio/';
 const history=[0,1].map(i=>Object.fromEntries(['intent',...stages,'done'].map(stage=>[
  stage,JSON.parse(protectedFile(root+'rc94-recovery-'+intent+'-'+i+'-'+stage+'.json',16384))
 ])));
 return verifyClosure(decision,closure,history,binding,Date.now());
}
