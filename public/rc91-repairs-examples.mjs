// Separate validation candidates for the five negative SNAT templates.
// These fixed controls do not infer an outcome or edit a customer input.
import {novelExamples} from './rc91-novel-examples.mjs';
import {holdoutExamples} from './rc91-holdout-examples.mjs';

export function repairsExamples(){
 if(arguments.length)throw Error('Fixed examples only.');
 const rows=[];
 for(const [part,inputs] of [['novel',novelExamples()],['holdout',holdoutExamples()]]){
  for(const [i,{id,group,text}] of inputs.entries()){
   const key=id.slice((group+'-'+part+'-').length);
   const prefix=text.match(/^ltm virtual (\/Common\/[A-Za-z][A-Za-z0-9_]*_)service /m)[1];
   const pool=prefix+'egress';
   // Use the first documentation address reserved for this example.
   const address=part==='novel'?'203.0.113.'+(2*i+1):'192.0.2.'+(250-2*i);
   const declaration='ltm snatpool '+pool+' { members { '+address+' } }';
   let change;
   if(key==='missing')change=text.replace('pool '+prefix+'missing','pool '+pool);
   else if(key==='no-pool')change=text.replace('ltm virtual ',declaration+'\nltm virtual ')
    .replace('type snat }','type snat pool '+pool+' }');
   else if(key==='empty')change=text.replace('ltm snatpool '+pool+' { }',declaration);
   else if(key==='domain')change=text.replace(' '+address+'%0 }',' }');
   else if(key==='unknown-domain')change=text.replace(address+'%777 }',address+' }');
   else continue;
   if(change===text)throw Error('SNAT template changed.');
   rows.push(Object.freeze({id:id+'-repair',group,label:'SNAT comparison · '+id,text:change}));
  }
 }
 return Object.freeze(rows);
}
