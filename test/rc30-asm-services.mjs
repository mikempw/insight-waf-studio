import {createHash} from 'node:crypto';
import {serviceCases} from './ltm-service.mjs';
const sha=s=>createHash('sha256').update(s).digest('hex');
export const asmMatrix=[];
export const controls=[];
const base=serviceCases.find(c=>c.module==='service/https').text;
function add(module,text){
 const index=asmMatrix.length,sha256=sha(text);
 if(!text.endsWith('\n')||text.includes("'")||asmMatrix.some(r=>r.sha256===sha256||r.module===module))throw Error(module);
 asmMatrix.push(Object.freeze({module,text,index,sha256}));
 return index;
}
for(const state of ['active','inactive'])for(const blocking of ['enabled','disabled'])for(const builder of ['enabled','disabled']){
 const policy='asm policy /Common/qa_guard { '+state+' policy-type security blocking-mode '+blocking+' policy-builder '+builder+' encoding utf-8 }\n';
 const label=['asm',state,blocking,builder].join('/');
 add(label+'/declaration',policy);
 for(const tls of [false,true])for(const logging of [false,true]){
   const bind='ltm policy /Common/qa_enforce { controls { asm } requires { http } rules { qa_default { actions { 0 { asm enable policy /Common/qa_guard } } } } strategy /Common/first-match }\n';
   const app=base.replace('profiles {','profiles { /Common/websecurity { }').replace('source-address-translation','policies { /Common/qa_enforce { } } '+(logging?'security-log-profiles { "/Common/Log illegal requests" } ':'')+'source-address-translation');
   const text=policy+bind+(tls?app:app.replace('91:443','91:80').replace('/Common/clientssl { context clientside } ',''));
   const id=label+'/'+(tls?'https':'http')+'/'+(logging?'log':'quiet');
   const good=add(id,text);
   if(state==='active'&&blocking==='enabled'&&builder==='disabled'&&logging){
     for(const [key,find,replacement,reason] of [
       ['policy','asm enable policy /Common/qa_guard','asm enable policy /Common/qa_missing','Reference the declared ASM policy.'],
       ['binding','policies { /Common/qa_enforce','policies { /Common/qa_missing','Attach the declared LTM policy.'],
       ['websecurity','/Common/websecurity { } ','','Include the websecurity profile.'],
       ['http','/Common/http { } ','','Restore HTTP processing.'],
       ['log','/Common/Log illegal requests','/Common/qa_missing','Choose the built-in illegal-request log profile.']
     ])controls.push({bad:add(id+'/missing-'+key,text.replace(find,replacement)),good,reason});
   }
 }
}
Object.freeze(asmMatrix);
export const asmMatrixPin=sha(JSON.stringify(asmMatrix));
