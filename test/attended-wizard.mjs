// Only these fixed proposals are available to the paired QA reservation.
// Nothing from the network selects a command, probe result or inverse.
import {readFileSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
import {callPlan} from '../lib/plan-mcp.mjs';
import {hash} from '../lib/live-verify.mjs';
import {compileProposal} from '../lib/verified-plan.mjs';
import {selfFacts} from './attended-self.mjs';
import {idleTrial} from './attended-idle.mjs';
import {wizardHttp} from './attended-http.mjs';
import {serviceBatch,editBatch} from './wizard-ltm-qualification.mjs';
import {networkBatches,interfaceBatch} from './wizard-network-qualification.mjs';
import {profileBatch,attachBatch} from './wizard-profile-qualification.mjs';

const suites={
 'wizard-survey':[serviceBatch],
 'wizard-preflight':[],
 'wizard-dependencies':[profileBatch,...networkBatches],
 'wizard-service':[serviceBatch,editBatch,attachBatch],
 'wizard-control':[serviceBatch,editBatch,attachBatch],
 'wizard-ssl':[profileBatch],
 'wizard-network':networkBatches,
 'wizard-interface':[interfaceBatch]
};
export const wizardScope=step=>Object.hasOwn(suites,step)?hash(JSON.stringify([step,suites[step]])):null;
function facts(guest,stage){
 const r=spawnSync('/usr/bin/ssh',[...guest,'bash -s'],{encoding:'utf8',timeout:25000,stdio:['pipe','pipe','ignore'],input:`set -eo pipefail
tmsh -q -c 'cd /; list net route-domain recursive;list ltm node recursive connection-limit;list ltm pool recursive monitor' </dev/null |
 awk '
 /^net route-domain Common\\/0 /{rd=1}
 /^ltm node Common\\/studio_trial_node /{node=1}
 /^ltm pool Common\\/studio_trial_pool /{pool=1}
 rd && $1=="Common/qa_client"{print "RD_CLIENT"}
 rd && $1=="Common/qa_server"{print "RD_SERVER"}
 node && $1=="connection-limit"&&$2=="0"{print "LIMIT_ZERO"}
 pool && $1=="monitor"&&$2=="none"{print "MONITOR_NONE"}
 /^}/{rd=node=pool=0}'
`});
 assert.equal(r.status,0);
 for(const value of r.stdout.trim().split('\n').filter(Boolean)){
  assert.ok(['RD_CLIENT','RD_SERVER','LIMIT_ZERO','MONITOR_NONE'].includes(value));
  stage(value);
 }
}
export async function wizardTrial(step,guest,client,confirm,ref,path,stage,linkProbe){
 assert.ok(wizardScope(step));
 if(step==='wizard-control'){
  const idle=await idleTrial(guest,client,confirm,ref,stage);
  const result=await wizardTrial('wizard-service',guest,client,confirm,ref,path,stage);
  return {...result,idle};
 }
 if(step==='wizard-dependencies'){
  await confirm();
  selfFacts(guest,stage);
  const groups={};
  for(const group of ['ssl','network']){
   stage(group);
   groups[group]=await wizardTrial('wizard-'+group,guest,client,confirm,ref,path,stage);
  }
  return {status:'OBSERVED',productionApproved:false,groups};
 }
 if(step==='wizard-service'){
  // Check the appliance's monitor query and timeout before committing.
  await confirm();
  const monitor=readFileSync(new URL('../lib/plan-monitor.sh',import.meta.url),'utf8').replaceAll('\r','');
  const probe=spawnSync('/usr/bin/ssh',[...guest,'bash -s'],{input:monitor+'\nmonitor_keys=/Common/qa_origin wait_monitors </dev/null\n',stdio:['pipe','ignore','ignore'],timeout:55000});
  if(probe.status!==0)throw Error('MONITOR_PROBE');
  stage('monitor-ready');
 }
 const retained=[],events=[],samples=[],proposals=[],tasks=[];
 const db=new DatabaseSync(path);
 const call=async(verb,args)=>{
  stage(verb);
  const result=await callPlan(verb,args,{guest,db,confirm,target:ref.target,actor:hash('attended'),
   async probe(phase){
    if(linkProbe)return linkProbe(phase,db);
    const sample=wizardHttp(client,stage);
    samples.push(sample);
    stage('http-'+phase+'-'+sample);
    return sample==='A'.repeat(16);
   }});
  events.push(result.status);
  stage(result.status);
  return result;
 };
 try{
  try{
   for(const change of suites[step]){
    proposals.push(hash(change));
    tasks.push(...compileProposal(change).map(r=>r.task));
    const {status,receipt}=await call('review',{change});
    assert.equal(status,'REVIEWED');
    const committed=await call('deploy',{receipt});
    if(committed.status==='RETAINED')retained.push(receipt);
    else{
     // Diagnostic only. The failure still stops the run.
     if(!linkProbe)stage('http-final-'+wizardHttp(client,stage));
     throw Error(committed.reason||'NOT_RETAINED');
    }
    assert.ok((await call('status',{})).receipt===receipt);
    await assert.rejects(call('deploy',{receipt}),/CONSUMED/);
   }
   if(step==='wizard-preflight'){
    const [mtu,automatic,self,route,domain]=networkBatches[0].split('\n');
    const joins=(...args)=>args.join('\n');
    for(const [name,change] of Object.entries({ssl:profileBatch,mtu,automatic,domain,self:joins(mtu,self),route:joins(mtu,self,route),
     pair:joins(mtu,automatic),network:networkBatches[0],clientRoute:route.replace('192.0.2.130','198.18.77.2')})){
     try{await call('review',{change});stage(name+'-reviewed')}
     catch(e){
      if(!/^(?:RUST_[A-Z_]+|ROLLBACK_BLOCK|MCPD_(?:FORWARD|INVERSE)_UNCONFIRMED|UNSUPPORTED_INVERSE)$/.test(e.message))throw e;
      stage(name+'-'+e.message);
     }
    }
   }
   if(step==='wizard-survey'){
    await confirm();
    facts(guest,stage);
    for(const [name,change] of Object.entries({edits:editBatch,attach:attachBatch,network:networkBatches[0],ssl:profileBatch})){
     try{await call('review',{change});stage(name+'-reviewed')}
     catch(e){
      if(!/^(?:RUST_[A-Z_]+|ROLLBACK_BLOCK|MCPD_REJECTED|UNSUPPORTED_INVERSE)$/.test(e.message))throw e;
      stage(name+'-'+e.message);
     }
    }
   }
  }finally{
   for(const receipt of retained.reverse())assert.equal((await call('rollback',{receipt})).status,'RESTORED');
  }
  assert.equal((await call('status',{})).status,'AVAILABLE');
  return {version:'17.5.1.6',build:'0.0.25',modules:ref.modules,proposals,tasks,events,samples,
   replayRejected:true,productionApproved:false,status:['wizard-survey','wizard-preflight'].includes(step)?'DIAGNOSTIC':'OBSERVED'};
 }finally{db.close()}
}
