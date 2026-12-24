// Narrow syntax comparisons. Keep the same listener, source, and policy scope.
import {firewallExamples} from './rc91-firewall-examples.mjs';

export function filterExamples(){
 const out=[];
 const add=(id,text)=>out.push(Object.freeze({id,text}));
 for(const {id,text} of firewallExamples()){
  if(id.endsWith('-decisive')){
   add(id+'-ly',text.replace('accept-decisive','accept-decisively'));
   add(id+'-words',text.replace('accept-decisive','accept decisively'));
   continue;
  }
  if(!text.includes('security firewall address-list '))continue;
  const declaration=text.replace(/addresses \{ ([^{} ]+) \}/,'addresses { $1 { } }');
  const reference=s=>s.replace(/address-lists \{ ([^{} ]+) \}/,'address-lists { $1 { } }');
  add(id+'-blocks',declaration);
  add(id+'-both',reference(declaration));
  if(/^[a-z]+-address-list$/.test(id))add(id+'-reference',reference(text));
 }
 return Object.freeze(out);
}
