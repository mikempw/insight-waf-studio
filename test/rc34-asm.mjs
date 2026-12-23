import {createHash} from 'node:crypto';
import {asmMatrix} from './rc30-asm-services.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const rows=[];
// Cross the established active, non-learning policy with dedicated backend TLS.
// The logging dimension controls the virtual's explicit profile attachment.
for(const blocking of ['enabled','disabled']){
 for(const transport of ['http','https']){
  for(const logging of ['quiet','log']){
   const base=asmMatrix.find(r=>r.module===['asm','active',blocking,'disabled',transport,logging].join('/'));
   const dedicated='ltm profile server-ssl /Common/qa_guard_tls { defaults-from /Common/serverssl }\n'+
     base.text.replace('/Common/serverssl { context serverside }','/Common/qa_guard_tls { context serverside }');
   for(const persistence of ['cookie','source_addr','none']){
     const text=persistence==='none'
       ?dedicated.replace('persist { /Common/cookie { default yes } } ','')
       :dedicated.replace('/Common/cookie','/Common/'+persistence);
     const module=['asm34',blocking,transport,logging,persistence].join('/');
     const sha256=sha(text);
     if(!text.endsWith('\n')||text.includes("'")||rows.some(r=>r.sha256===sha256))throw Error(module);
     rows.push(Object.freeze({module,index:rows.length,text,sha256}));
   }
  }
 }
}
export const asm34=Object.freeze(rows);
export const asm34Pin=sha(JSON.stringify(asm34));
