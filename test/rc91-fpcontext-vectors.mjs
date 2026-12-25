// Separate the transport context from the HTTP context on two services.
// Keep the original HTTPS service, including its cookie and two backends.
import {commands as original} from './ltm-transaction.mjs';
import {faststackVectors} from './rc91-faststack-vectors.mjs';

export function fpcontextVectors(){
 if(arguments.length)throw Error('Fixed contexts only');
 const bridge=faststackVectors().find(r=>r.id==='bridge-stock').commands;
 const rows=[],forms=[['all',' { context all }'],['empty',' { }'],['bare','']];
 for(const [name,service] of [['bridge',bridge],['cookie',original],
  ['plain',original.map(line=>line.replace(' persist replace-all-with { /Common/cookie { default yes } }',''))]]){
  for(const [t,tcp] of forms)for(const [h,http] of forms){
   const commands=service.map(line=>line.replace(/profiles add \{ \/Common\/tcp \{ (?:context all )?\} \/Common\/http \{ context all \}/,
    'profiles add { /Common/tcp'+tcp+' /Common/http'+http));
   rows.push(Object.freeze({id:[name,t,h].join('-'),commands:Object.freeze(commands)}));
  }
 }
 return Object.freeze(rows);
}
