// Supplemental merge-only controls use different names and endpoints.
import {adminFlagsExamples} from '../public/rc91-adminflags-examples.mjs';

export function statuswordExamples(){
 const rows=[],services=adminFlagsExamples();
 for(const family of ['four','six'])for(const kind of ['member','node']){
  const base=services.find(r=>r.id===family+'-'+kind+'-invalid-state').text
   .replaceAll('edge91_','studio91_').replaceAll(':8443 ',':8080 ')
   .replaceAll('198.18.78.','198.18.92.').replaceAll('198.18.77.','198.18.91.')
   .replaceAll('db8:78:','db8:92:').replaceAll('db8:77:','db8:91:');
  for(const [key,values] of Object.entries({
   state:['enabled','disabled','unchecked','checking','invalid','dis','user-up','user-down','unknown'],
   session:['enabled','disabled','invalid','user-enabled']
  }))for(const word of values){
   const text=base.replace(' state disabled ',' '+key+' '+word+' ');
   rows.push({id:[family,kind,key,word].join('-'),text});
  }
 }
 return rows;
}
