// Independent prefixes plus an explicit inverse against each starting pool.
import {quorumVectors} from './rc91-quorum-vectors.mjs';
export function thresholdVectors(){
 if(arguments.length)throw Error('Fixed transactions only');
 const vectors=quorumVectors(),out=[];
 const add=(id,commands)=>out.push(Object.freeze({id,commands:Object.freeze(commands)}));
 for(const key of ['two','optional']){
  const initial=vectors.find(row=>row.id===key+'-restore').commands;
  add(key+'-prefix',initial.slice(0,5));
 }
 const tcp='/Common/tcp',http='/Common/http',pair=http+' '+tcp,all=http+' and '+tcp;
 for(const [family,monitor] of [['one','min 1 of { '+pair+' }'],['both','min 2 of { '+pair+' }'],['all',all]]){
  const initial=vectors[0].commands.slice(0,4);
  initial[2]=initial[2].replace('monitor '+http+' ','monitor '+monitor+' ');
  const edit='modify ltm pool /Common/qa_origin monitor ';
  add(family+'-setup',initial);
  const forward=[...initial,edit+tcp];
  add(family+'-edit',forward);
  add(family+'-inverse',[...forward,edit+monitor]);
  add(family+'-partial',[...forward,edit+http]);
  if(family!=='all')add(family+'-conjunction',[...forward,edit+monitor.replace(pair,all)]);
 }
 return Object.freeze(out);
}
