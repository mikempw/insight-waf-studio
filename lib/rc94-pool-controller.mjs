// Private controller-to-service connection. Neither application requests
// nor MCP messages may supply transports, authorities or journal handles.
import {PassThrough,Writable} from 'node:stream';
import {deployPool,poolTrialSteps} from './rc88-deployment.mjs';
import {runPoolService} from './pool-service-host.mjs';
import {evaluateDeployment as evaluateReadiness} from './rc94-admission.mjs';
import {readinessScope} from './rc47-readiness.mjs';
import {serveIsolatedPool} from './pool-mcp-service.mjs';
import {openIsolatedPool} from './rc88-deployment-mcp.mjs';
import {isolatedPriorityAdapter,priorityDigests} from './pool-priority-adapter.mjs';
const check=value=>{if(!value)throw Error('Unconfirmed pool workflow')};

function streams(){
 const input=new PassThrough(),output=new PassThrough();
 // Deliver EOF to the service after the client consumes its final reply.
 const stdin=new Writable({
  write(chunk,_,cb){input.write(chunk,cb)},
  destroy(err,cb){input.end();cb(err)}
 });
 return {input,output,peer:{stdin,stdout:output},end(){stdin.destroy();input.end()}};
}

// Deployment is gated on both sides. A failed service hello or a conflicting
// terminal receipt can never produce a successful controller response.
export async function runQualifiedPool(plan,evidence,context){
 const gate=evaluateReadiness(plan,evidence);
 if(!gate.deploymentEnabled||gate.blockers.length)
  return {status:'HOLD',dispatched:false,blockers:gate.blockers};
 const scope=readinessScope(plan);
 const {controller,service}=context;
 check(scope&&plan.proposal===priorityDigests.proposal&&plan.inverse===priorityDigests.inverse&&
  plan.probeCount===16&&controller.journal!==service.storage);
 const wire=streams();
 const done=runPoolService(plan,evidence,{...service,async bindAuthenticatedPeer(s,adapter,epoch){
  check(s===scope&&adapter===plan.adapter&&epoch===evidence.reservation.epoch);
  const device=await service.openQualifiedDevice(s,adapter,epoch);
  return {input:wire.input,output:wire.output,device};
 }}).catch(()=>null).then(result=>{wire.output.end();return result});
 try{
  const result=await deployPool(plan,evidence,{authority:controller.authority,journal:controller.journal,transport:wire.peer});
  wire.end();
  const confirmed=await done;
  check(confirmed?.status===result.status&&confirmed.scope===scope&&controller.journal.status(scope)===result.status);
  return result;
 }catch{return {scope,status:'UNCONFIRMED',dispatched:null}}
 finally{wire.end();await done}
}

// Real VE trials use the same tools and sequence with an obligatory inverse.
// A trial cannot retain a changed configuration or consume a deployment grant.
export async function runIsolatedPool(plan,epoch,expires,context){
 const scope=readinessScope(plan);
 const {journal,serviceJournal,authority,device}=context;
 check(scope&&journal!==serviceJournal&&journal.status(scope)===null&&serviceJournal.status(scope)===null);
 const p=Object.freeze({...plan}),wire=streams();
 const adapter=isolatedPriorityAdapter(p,epoch,expires,device);
 const done=serveIsolatedPool({input:wire.input,output:wire.output,plan:p,epoch,authority,
  journal:serviceJournal,adapter}).catch(()=>null);
 let client;
 try{
  client=await openIsolatedPool(p,epoch,wire.peer);
  const flow=poolTrialSteps(p);
  let consumed=false,step=flow.next();
  async function effect(op){
   if(['CANCELLED','QUARANTINED'].includes(op))return journal.record(scope,op);
   check(Date.now()<expires&&authority.checkOriginal(p.target,scope,epoch,op)===true);
   switch(op){
    case 'begin':return journal.begin(p);
    case 'inspect':return client.inspect();
    case 'baseline':case 'changed':case 'restored':return client.probe(op);
    case 'consume':
     check(!consumed);
     consumed=authority.consumeTrial(scope,p.requestId,epoch)===true;
     return consumed;
    case 'apply':case 'inverse':check(consumed);return client[op]();
    case 'DISPATCHING':case 'APPLIED':case 'RESTORING':case 'RECOVERED':
     check(consumed);return journal.record(scope,op);
    default:throw Error('Unknown workflow stage');
   }
  }
  while(!step.done){
   let reply;
   try{reply=await effect(step.value)}catch(e){step=flow.throw(e);continue}
   step=flow.next(reply);
  }
  wire.end();
  const remote=await done;
  const status=step.value;
  const state=journal.status(scope);
  check(remote===status&&state===serviceJournal.status(scope));
  check(state===(['REHEARSED','RECOVERED_FAILURE'].includes(status)?'RECOVERED':status));
  return {status,state,scope,productionApproved:false};
 }finally{wire.end();client?.close();await done}
}
