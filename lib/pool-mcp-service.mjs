// Private stream only. The trusted host supplies the plan, original controller
// checks, independent journal and device capability. No configuration or
// authority is ever taken from the wire. There is no network listener.
import {isDeepStrictEqual as same} from 'node:util';
import {readinessScope,plainRecord} from './rc47-readiness.mjs';
import {priorityDigests} from './pool-priority-adapter.mjs';
import {poolTools} from './rc88-deployment-mcp.mjs';
import {deploymentSession,isolatedSession} from './rc88-deployment-session.mjs';
import {deploymentSteps,poolTrialSteps} from './rc88-deployment.mjs';

const requireValid=ok=>{if(!ok)throw Error('Pool service refused request')};
const version='2025-11-25';
const prefix='bigip_deployment_pool_';
const phases=['baseline','changed','restored'];
const tools=['inspect','apply','inverse',...phases];
const failed={isError:true,content:[{type:'text',text:'Pool operation unconfirmed'}]};

// One authenticated controller channel per plan. The service runs a separate
// copy of the required sequence. Its reservation cannot be resumed by a
// replacement process or by connecting a second client.
export function servePoolMcp(options){return serve(options,false)}
export function servePoolTrialMcp(options){return serve(options,true)}

export function serveIsolatedPool(options){return serve(options,true,true)}
async function serve({input,output,plan,epoch,authority,journal,adapter},trial,isolated=false){
 const scope=readinessScope(plan);
 requireValid(scope&&typeof epoch==='string'&&/^[a-f0-9]{64}$/.test(epoch));
 const p=Object.freeze({...plan});
 if(trial)requireValid(p.probeCount===16&&p.proposal===priorityDigests.proposal&&
  p.inverse===priorityDigests.inverse&&typeof authority?.claimRehearsal==='function');
 let nonce,seq=0,serial=0,closed=false,last=Date.now(),wire,reply,authorized=false;
 const flow=trial?poolTrialSteps(p):deploymentSteps(p);
 let step=flow.next();
 function close(){
  closed=true;
  input.destroy();
  output.destroy();
 }
 input.on('error',close);output.on('error',close);
 output.once('close',close);
 function guard(op){
  const now=Date.now();
  requireValid(!closed&&!input.destroyed&&output.writable&&now>=last&&
   authority.checkOriginal(p.target,scope,epoch,op)===true);
  last=Date.now();
  requireValid(last>=now);
 }
 const session=(isolated?isolatedSession:deploymentSession)(p,{async call(name,args){
  const bound={...args,session:nonce};
  requireValid(same(bound,wire)&&name===prefix+wire.op);
  guard(args.op);
  if(args.op==='apply'||args.op==='inverse'){
   requireValid(authorized&&journal.status(scope)===(args.op==='apply'?'DISPATCHING':'RESTORING'));
   guard(args.op);
  }
  // The adapter owns immutable material and enforces atomic state and
  // epoch checks on the device. Never hand it raw wire arguments.
  const raw=await adapter.call(name,args);
  requireValid(plainRecord(raw));
  const saved=structuredClone(raw);
  guard(args.op);
  reply={...saved,session:nonce};
  return saved;
 }},epoch);
 function advance(){
  while(!step.done&&!tools.includes(step.value)){
   const op=step.value;
   let value;
   if(op==='CANCELLED'||op==='QUARANTINED')journal.record(scope,op);
   else{
    guard(op);
    if(op==='begin')value=journal.begin(p);
    else if(op==='consume'){
     authorized=(trial?authority.claimRehearsal(scope,p.requestId,epoch,nonce):
      authority.claimDispatch(scope,p.requestId,epoch,nonce))===true;
     value=authorized;
    }else journal.record(scope,op);
   }
   step=flow.next(value);
  }
 }
 async function invoke(params){
  requireValid(plainRecord(params)&&plainRecord(params.arguments)&&!step.done);
  const a=params.arguments;
  if(!nonce){
   requireValid(typeof a.session==='string'&&/^[a-f0-9]{64}$/.test(a.session)&&a.op==='inspect');
   nonce=a.session;
  }
  const action=step.value==='begin'?'inspect':step.value==='consume'?'apply':step.value;
  const op=phases.includes(action)?'probe':action;
  const fields=op==='probe'?{phase:action,servicePlan:p.servicePlan,required:p.probeCount}:
   op==='apply'?{expected:p.baseline,change:p.proposal}:
   op==='inverse'?{expected:p.expected,change:p.inverse}:{};
  wire={scope,epoch,target:p.target,adapter:p.adapter,requestId:p.requestId,
   session:nonce,seq:++seq,op,...fields};
  requireValid(same(params,{name:prefix+op,arguments:wire}));
  advance();
  requireValid(!step.done&&step.value===action);
  reply=null;
  let value;
  try{
   value=await (op==='probe'?session.probe(action):session[op]());
  }catch{
   step=flow.throw(Error('Unconfirmed operation'));
   advanceAfter();
   return failed;
  }
  step=flow.next(value);
  advanceAfter();
  requireValid(reply!==null);
  return {isError:false,content:[{type:'text',text:JSON.stringify(reply)}]};
 }
 function advanceAfter(){
  // Approval and dispatch intent are deferred until an exact apply request.
  if(step.value!=='consume')advance();
 }
 async function request(line){
  const msg=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(line));
  let result;
  const id=++serial;
  if(id===1){
   requireValid(same(msg,{jsonrpc:'2.0',id,method:'initialize',params:{
    protocolVersion:version,capabilities:{},clientInfo:{name:isolated?'studio-isolated':trial?'studio-rehearsal':'studio-deployment',version:'88'}}}));
   guard('connect');
   result={protocolVersion:version,serverInfo:{name:isolated?'studio-pool-isolated':trial?'studio-pool-rehearsal':'studio-pool-deployment',version:'88'},
    capabilities:{tools:{listChanged:false}}};
  }else if(id===2){
   requireValid(same(msg,{jsonrpc:'2.0',method:'notifications/initialized',params:{}}));
   return;
  }else if(id===3){
   requireValid(same(msg,{jsonrpc:'2.0',id:id-1,method:'tools/list',params:{}}));
   result={tools:poolTools()};
  }else{
   requireValid(plainRecord(msg)&&same(msg,{jsonrpc:'2.0',id:id-1,method:'tools/call',params:msg.params}));
   result=await invoke(msg.params);
  }
  requireValid(output.writable&&!closed);
  output.write(JSON.stringify({jsonrpc:'2.0',id:msg.id,result})+'\n');
 }
 try{
  const line=Buffer.alloc(65536);
  let used=0;
  for await(const chunk of input){
   requireValid(Buffer.isBuffer(chunk));
   for(const byte of chunk){
    requireValid(used<line.length);
    line[used++]=byte;
    if(byte===10){
     await request(line.subarray(0,used));
     used=0;
    }
   }
  }
  // Clean EOF after the second baseline read can mean the controller
  // declined to consume approval. No apply message has arrived here.
  if(!used&&!step.done&&step.value==='consume'&&!authorized&&journal.status(scope)==='RESERVED'){
   step=flow.next(false);
   advanceAfter();
  }
  requireValid(!used&&step.done);
  return step.value;
 }catch{return 'HOLD'}
 finally{session.close();close()}
}
