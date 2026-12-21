import {createHash} from 'node:crypto';
import {serviceCases} from './ltm-service.mjs';
const digest=s=>createHash('sha256').update(s).digest('hex');
const base=serviceCases.find(r=>r.module==='service/https').text;
export const extended=[];
function record(module,text){
 const sha256=digest(text);
 if(text.includes("'")||!text.endsWith('\n')||extended.some(r=>r.module===module||r.sha256===sha256))throw Error(module);
 extended.push({module,index:extended.length,text,sha256});
}
const persist=(body,name)=>body.replace('/Common/cookie','/Common/'+name);
for(const mon of ['tcp','http','https']){
 for(const timing of [[3,10],[10,31]]){
  const [interval,timeout]=timing;
  const probe='ltm monitor '+mon+' /Common/qa_probe { defaults-from /Common/'+mon+' interval '+interval+' timeout '+timeout+' }\n';
  for(const side of ['client','server','both']){
   let service=base.replace('monitor /Common/https','monitor /Common/qa_probe');
   let defs=probe;
   for(const kind of ['client','server']){
    if(side!==kind&&side!=='both')continue;
    const name='/Common/qa_'+kind;
    service=service.replace('/Common/'+kind+'ssl',name);
    defs+='ltm profile '+kind+'-ssl '+name+' { defaults-from /Common/'+kind+'ssl }\n';
   }
   for(const name of ['cookie','source_addr','ssl']){
    record(['extended',mon,interval,side,name].join('/'),defs+persist(service,name));
   }
  }
 }
}
const policy='ltm policy /Common/qa_route { controls { forwarding } requires { http } rules { qa_default { actions { 0 { forward select pool /Common/qa_pool } } } } strategy /Common/first-match }\n';
for(const name of ['cookie','source_addr']){
 for(const attached of [false,true]){
  for(const event of ['none','CLIENT_ACCEPTED','HTTP_REQUEST','HTTP_RESPONSE']){
   const rule=event==='none'?'':'ltm rule /Common/qa_hook {\n    when '+event+' { return }\n}\n';
   const options=(attached?'policies { /Common/qa_route { } } ':'')+(rule?'rules { /Common/qa_hook } ':'');
   const service=persist(base,name).replace('source-address-translation',options+'source-address-translation');
   record(['hooks',name,attached?'policy':'plain',event].join('/'),rule+(attached?policy:'')+service);
  }
 }
}
export const extendedPin=digest(JSON.stringify(extended));
