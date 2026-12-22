// Fixed, independent verify-merge proposals. No transport or deployment rights.
import {createHash} from 'node:crypto';
import {services} from './rc30-modes.mjs';
const sha=text=>createHash('sha256').update(text).digest('hex');
export const ltm=[];
for(const family of ['ipv4','ipv6']){
 for(const monitor of ['tcp','http','https']){
   const base=services.find(c=>c.module==='modes/'+family+'/'+monitor+'/none/automap').text;
   for(const threshold of [1,2]){
     for(const [interval,timeout] of [[3,10],[10,31]]){
       const module=['priority',family,monitor,threshold,interval,timeout].join('/');
       const probe='ltm monitor '+monitor+' /Common/qa_probe { defaults-from /Common/'+monitor+
         ' interval '+interval+' timeout '+timeout+' }\n';
       const text=probe+base
         .replace('qa_origin { members','qa_origin { min-active-members '+threshold+' monitor /Common/qa_probe members')
         .replace('qa_n1:8443 {','qa_n1:8443 { priority-group 10')
         .replace('qa_n2:8443 {','qa_n2:8443 { priority-group 5');
       const sha256=sha(text);
       if(text.includes("'")||!text.endsWith('\n')||ltm.some(c=>c.sha256===sha256))throw Error(module);
       ltm.push(Object.freeze({module,index:ltm.length,text,sha256}));
     }
   }
 }
}
Object.freeze(ltm);
export const ltmPin=sha(JSON.stringify(ltm));
