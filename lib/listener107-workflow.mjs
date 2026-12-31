// Offline fault rehearsal. Feed the generator synthetic observations and
// a private test journal. No device transport, command payload, real grant,
// MCP handler, deployment approval or publication of appliance evidence.
import {createHash} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {listener107} from '../public/listener-scope107.mjs';
import {reviewListener107} from './listener107-review.mjs';
import {listenerBatch107} from './listener107-journal.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const digest=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const check=ok=>{if(!ok)throw Error('LISTENER_MODEL_HOLD')};
const states=['EMPTY','NET','POOL','LIVE'];
const phases=['NETWORK','FALLBACK','LISTEN'];
const profile='17.5.1.6 0.0.25 standalone gtm,ltm nominal isolated';
const result=(id,status,reason)=>({id,status,reason,modelOnly:true,trafficVerified:false,
 rollbackVerified:false,productionApproved:false,deploymentEnabled:false});

// saved covers base and LTM. GTM autosaves separately, so an intermediate
// fingerprint binds the original GTM digest and the current running state.
// The complete GTM file must independently match at both quiet boundaries.
export function listenerBaseline107({running,saved,untouched,gtm}){
 check([running,saved,untouched,gtm].every(digest));
 return hash(JSON.stringify(['listener107/model',running,saved,untouched,gtm]));
}

export function* modelListenerWorkflow107(journal,authorization){
 check(arguments.length===2);
 const binding=Object.freeze(structuredClone(authorization));
 const {change,undo}=listener107;
 const {stages,proposal}=reviewListener107({change,undo});
 const id=journal.create(binding);
 const known=[binding.baseline],observer={};
 let sequence=0,origin,current=0,token,failed=false,reason='INITIAL';
 function* ask(op,name,detail={}){
  reason=op+' '+name;
  const request=Object.freeze({modelOnly:true,sequence:++sequence,op,name,...detail});
  const reply=yield request;
  check(same(binding,authorization)&&same(reply,{sequence,value:reply?.value}));
  return structuredClone(reply.value);
 }
 function* guard(action){
  check(same(yield* ask('GUARD',action),binding));
 }
 function* wait(seconds){
  check((yield* ask('WAIT',String(seconds)))===seconds);
 }
 function* read(depth,quiet=false){
  const state=states[depth];
  const frame=yield* ask('READ',state);
  const {running,saved,gtm,untouched}=frame;
  check(same(frame,{binding,state,running,saved,gtm,untouched,profile,exact:true})&&digest(gtm));
  if(!origin){
   check(!depth&&listenerBaseline107(frame)===binding.baseline);
   origin=frame;
  }
  check(saved===origin.saved&&untouched===origin.untouched);
  const fingerprint=listenerBaseline107({...frame,gtm:origin.gtm});
  if(known[depth])check(known[depth]===fingerprint);
  else check(!known.includes(fingerprint));
  if(quiet)check(gtm===origin.gtm);
  return {fingerprint,settled:gtm===origin.gtm};
 }
 function* validate(name,digest){
  const verdict=yield* ask('VALIDATE',name,{digest});
  check(verdict==='CLEAN'||verdict==='REJECTED');
  return verdict==='CLEAN';
 }
 function* probe(name){
  yield* guard('DNS '+name);
  const response=yield* ask('DNS',name);
  yield* guard('CONFIRMED DNS '+name);
  yield* read(current,name!=='ACTIVE');
  // The isolated client already performs DNS wire checks. Use the same
  // summarized phases as the lifecycle, with one observer throughout.
  const {client,elapsedMs,answer}=response;
  check(same(response,{client,elapsedMs,answer})&&digest(client)&&client!==binding.target&&
   Number.isSafeInteger(elapsedMs)&&elapsedMs>0&&elapsedMs<=95000);
  if(name==='BEFORE')observer.client=client;
  check(observer.client===client);
  const valid=answer===(name==='ACTIVE'?'A'.repeat(16):'SILENT');
  if(!valid)check(name==='ACTIVE');
  observer[name]=valid;
 }
 function* pair(index,forward){
  const phase=(forward?'':'UN')+phases[index];
  const digest=forward?stages[index].forward:stages[index].remove;
  check(digest===listenerBatch107(phase));
  const next=current+(forward?1:-1),quiet=forward&&index<2;
  yield* read(current,quiet);
  if(!(yield* validate(phase,digest))){
   check(forward);
   yield* read(current,quiet);
   return false;
  }
  yield* guard(phase);
  yield* read(current,quiet);
  const state=journal.inspect(id);
  check(state.depth===current&&state.current===known[current]&&
   (forward?state.next:state.reverse)===phase&&!state.pending);
  token=journal.prepare(id,binding,phase,known[current]);
  // Once prepared, even loss of the model driver requires reconciliation.
  check((yield* ask('PAIR',phase,{digest}))==='CLEAN');
  if(phase==='NETWORK')yield* wait(5);
  const {fingerprint}=yield* read(next,phase==='NETWORK');
  // Confirmation consumes the token even when persistence fails. The
  // durable pending intent already prevents replay in that case.
  const receipt=token;
  token=null;
  const confirmed=journal.confirm(id,binding,receipt,fingerprint);
  check(!confirmed.pending&&confirmed.depth===next&&confirmed.current===fingerprint);
  known[next]=fingerprint;
  current=next;
  if(forward){
   check(yield* validate('INVERSE '+phase,stages[index].remove));
   yield* read(current,phase==='NETWORK');
  }
  return true;
 }
 try{
  yield* guard('BEGIN');
  yield* read(0,true);
  yield* wait(15);
  yield* read(0,true);
  check(yield* validate('FULL',proposal));
  for(const i of [0,1]){
   const both=[...listener107.commands.slice(2*i,2*i+2),...undo.split('\n').slice(4-2*i,6-2*i)];
   check(yield* validate('PREFLIGHT '+phases[i],stages[i].forward));
   check(yield* validate('COMBINED '+phases[i],hash(both.join('\n'))));
   yield* read(0,true);
  }
  yield* probe('BEFORE');
  for(const i of [0,1,2]){
   if(!(yield* pair(i,true))){failed=true;break}
  }
  if(current===3)yield* probe('ACTIVE');
  // A failed DNS answer permits only the already rehearsed guarded inverse.
  // A refused forward validation can undo only the confirmed prefix.
  if(!current)journal.reconcile(id,binding,binding.baseline);
  while(current)yield* pair(current-1,false);
  check(journal.inspect(id).state==='AWAITING_CLEANUP');
  for(let i=0;i<12;i++){
   if((yield* read(0)).settled)break;
   check(i<11);
   yield* wait(3);
  }
  yield* wait(15);
  yield* read(0,true);
  yield* probe('AFTER');
  yield* guard('RESTORED');
  const {fingerprint}=yield* read(0,true);
  check(journal.settle(id,binding,fingerprint).state==='RESTORED');
  if(failed||!observer.ACTIVE)return result(id,'MODEL_RECOVERED_FAILURE',failed?'FORWARD_REFUSED':'DNS_FAILED');
  return result(id,'MODEL_RESTORED',null);
 }catch{
  return result(id,'MODEL_HOLD',reason);
 }finally{
  if(token)journal.uncertain(id,binding,token);
 }
}
