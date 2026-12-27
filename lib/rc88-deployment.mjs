// Controller internals only. This file has no HTTP, MCP-server or CLI entry point.
// No call from a browser may supply a transport, authority or evidence record.
import {evaluateDeployment as evaluateReadiness} from './rc94-admission.mjs';
import {readinessScope} from './rc47-readiness.mjs';
import {openPoolMcp} from './rc88-deployment-mcp.mjs';

function requireProof(ok){
 if(!ok)throw Error('Deployment proof incomplete');
}

// This pure sequence emits requests, never IO or authorization. The journal
// records intent before the first possible change. No write is retried.
export function deploymentSteps(plan){return sequence(plan,false)}

// The rehearsal service always requires restoration, even when all change
// probes pass. The caller cannot select this behavior in an MCP argument.
export function poolTrialSteps(plan){return sequence(plan,true)}

function* sequence(plan,trial){
 const scope=readinessScope(plan);
 requireProof(scope);
 const {baseline,expected}=plan;
 let dispatched=false,reserved=false;
 try{
  requireProof((yield 'begin')===scope);
  reserved=true;
  requireProof((yield 'inspect')===baseline);
  requireProof((yield 'baseline')===true);
  requireProof((yield 'inspect')===baseline);
  requireProof((yield 'consume')===true);
  yield 'DISPATCHING';
  dispatched=true;
  let acknowledged=false,healthy=false,inverted=false;
  try{acknowledged=(yield 'apply')===true}catch{/* Read back before any recovery. */}
  const observed=yield 'inspect';
  requireProof(observed===baseline||observed===expected);
  if(observed===expected){
   yield 'APPLIED';
   if(acknowledged){
    try{healthy=(yield 'changed')===true}catch{/* Reconcile under the same fence. */}
   }
   requireProof((yield 'inspect')===expected);
   if(healthy&&!trial){
    // Running-state verification only. No persistence or HA assertion.
    yield 'VERIFIED';
    return 'VERIFIED';
   }
  }
  yield 'RESTORING';
  if(observed===expected){
   // A rejected or lost acknowledgement does not establish final state.
   // A sealed session or lost fence will prevent the subsequent read.
   try{inverted=(yield 'inverse')===true}catch{/* Never replay a lost inverse. */}
  }
  requireProof((yield 'inspect')===baseline);
  requireProof((yield 'restored')===true);
  requireProof((yield 'inspect')===baseline);
  yield 'RECOVERED';
  // A settled baseline after an uncertain acknowledgement contains a
  // failure. It cannot prove a successful commit and inverse.
  if(trial)return acknowledged&&healthy&&inverted?'REHEARSED':'RECOVERED_FAILURE';
  return 'RECOVERED';
 }catch{
  if(!reserved)return 'DENIED';
  const terminal=dispatched?'QUARANTINED':'CANCELLED';
  try{yield terminal}catch{return 'JOURNAL_UNCONFIRMED'}
  return terminal;
 }
}

// The release decision is mandatory, even if all other checks pass.
// Deployment requires a single-use approval on the original controller and
// a still-effective management fence, including during compensation.
export async function deployPool(plan,evidence,{authority,journal,transport}){
 const scope=readinessScope(plan);
 const release=evaluateReadiness(plan,evidence);
 if(!scope||release.deploymentEnabled!==true||release.blockers.length){
  return {status:'HOLD',blockers:release.blockers,dispatched:false};
 }
 const p=Object.freeze({...plan});
 const proof=structuredClone(evidence);
 const {epoch,expires}=proof.reservation;
 let session;
 let last=Date.now(),consumed=false,fenced=true;
 function guard(op){
  const now=Date.now();
  requireProof(now>=last&&now<expires);
  last=now;
  requireProof(fenced);
  fenced=false;
  requireProof(authority.checkOriginal(p.target,scope,epoch,op)===true);
  const after=Date.now();
  requireProof(after>=now&&after<expires);
  last=after;
  fenced=true;
  if(!consumed||op==='DISPATCHING'||op==='apply'){
   const gate=evaluateReadiness(p,proof,after);
   requireProof(gate.deploymentEnabled===true&&gate.blockers.length===0);
  }
 }
 function effect(op){
  if(op==='CANCELLED'||op==='QUARANTINED')return journal.record(scope,op);
  guard(op);
  switch(op){
   case 'begin':return journal.begin(p);
   case 'consume':
    consumed=authority.consumeDeploymentApproval(scope,p.requestId,epoch)===true;
    return consumed;
   case 'inspect':return session.inspect();
   case 'baseline':case 'changed':case 'restored':return session.probe(op);
   case 'apply':case 'inverse':requireProof(consumed);return session[op]();
   case 'DISPATCHING':case 'APPLIED':case 'RESTORING':case 'VERIFIED':case 'RECOVERED':
    requireProof(consumed);return journal.record(scope,op);
   default:throw Error('Invalid deployment operation');
  }
 }
 try{
  guard('connect');
  session=await openPoolMcp(p,epoch,transport);
  const flow=deploymentSteps(p);
  let step=flow.next();
  while(!step.done){
   const op=step.value;
   let reply;
   try{reply=await effect(op)}catch(error){step=flow.throw(error);continue}
   step=flow.next(reply);
  }
  return {status:step.value,scope};
 }finally{session?.close()}
}
