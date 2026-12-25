// Only edits to the in-batch lab pool, never to any pre-existing object.
import {editVectors} from './rc91-edit-vectors.mjs';
export function quorumVectors(){
 if(arguments.length)throw Error('Fixed transactions only');
 const initial=editVectors()[0].commands.slice(0,4);
 const rows=[];
 const http='/Common/http',tcp='/Common/tcp',both=http+' and '+tcp;
 const min=(n,values=http+' '+tcp)=>'min '+n+' of { '+values+' }';
 const add=(id,...edits)=>rows.push(Object.freeze({id,commands:Object.freeze([
  ...initial,...edits.map(value=>'modify ltm pool /Common/qa_origin monitor '+value)
 ])}));
 for(const [id,value] of [
  ['both',both],['opposite',tcp+' and '+http],['any',min(1)],['every',min(2)],
  ['majority',min(2,http+' '+tcp+' /Common/https')],['conjunction',min(1,both)],
  ['bare','min 1 { '+http+' '+tcp+' }'],['one',min(1,http)],
  ['single',http],['short','http and tcp'],['none','none'],['default','default'],
  ['repeated',http+' and '+http],['mixed',http+' and http'],['duplicate',min(2,http+' '+http)],
  ['missing',http+' and /Common/qa_absent'],['missing-list',min(1,http+' /Common/qa_absent')],
  ['zero',min(0)],['excess',min(3)]
 ])add(id,value);
 for(const [key,value] of [['all',both],['minimum',min(1)],['two',min(2,both)],['optional',min(1,http+' /Common/qa_absent')]]){
  add(key+'-restore',value,http);
  add(key+'-wrong',value,tcp);
 }
 add('strict-to-loose',both,min(1));
 add('loose-to-strict',min(1),both);
 return Object.freeze(rows);
}
