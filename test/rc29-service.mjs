// Independent file-merge proposals for the pinned 17.5.1.6 lab.
import {createHash} from 'node:crypto';
import {serviceCases} from './ltm-service.mjs';
const digest=s=>createHash('sha256').update(s).digest('hex');
const rows=[];
function record(module,text){
 const sha256=digest(text);
 if(text.includes("'")||!text.endsWith('\n')||rows.some(r=>r.sha256===sha256||r.module===module))throw Error(module);
 rows.push({module,index:0,text,sha256});
}
const get=id=>serviceCases.find(c=>c.module===id).text;
for(const kind of ['member','node']){
 const original=get('balance/weighted-least-connections-'+kind);
 for(const [a,b] of [[1,1],[1,0],[0,1],[0,0],[10,200],[4294967295,2],[2,4294967296],[-1,1]]){
   let body=original;
   for(const [node,n] of [['a',a],['b',b]]){
     const token=kind==='member'?'qa_'+node+':8443 {':'ltm node /Common/qa_'+node+' {';
     body=body.replace(token,token+' connection-limit '+n);
   }
   record('weighted/'+kind+'/'+a+'-'+b,body);
 }
 const wrong=kind==='member'?original.replaceAll('ltm node /Common/qa_a {','ltm node /Common/qa_a { connection-limit 10').replaceAll('ltm node /Common/qa_b {','ltm node /Common/qa_b { connection-limit 10'):original.replaceAll(':8443 {',':8443 { connection-limit 10');
 record('weighted/'+kind+'/other-level',wrong);
}
for(const protocol of ['https','http2']){
 for(const setting of ['enabled','disabled','omitted','invalid']){
   for(const parent of ['clientssl','qa_missing']){
     const opt=setting==='omitted'?'':' renegotiation '+setting;
     const body='ltm profile client-ssl /Common/qa_h2 { defaults-from /Common/'+parent+opt+' }\n'+
       get(protocol==='http2'?'profile/http2':'service/https').replace('/Common/clientssl','/Common/qa_h2');
     record(protocol+'/'+parent+'/'+setting,body);
   }
 }
}
for(const kind of ['member','node']){
 const body=get('balance/weighted-least-connections-'+kind);
 for(const count of [0,1,2]){
   const limited=kind==='member'?body.replaceAll(':8443 {',':8443 { connection-limit 30'):body.replace(/ltm node (\S+) \{/g,'ltm node $1 { connection-limit 30');
   const affected=['a','b'].slice(0,count).reduce((text,n)=>text.replace('qa_'+n+':8443 {','qa_'+n+':8443 { session user-disabled'),limited);
   record('disabled/'+kind+'/'+count,affected);
 }
}
export const rc29Cases=Object.freeze(rows.map(Object.freeze));
export const rc29Digest=digest(JSON.stringify(rows));
