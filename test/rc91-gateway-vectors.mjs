import {h2Examples} from '../public/rc91-h2-examples.mjs';

// Exercise both parsers against equivalent profiles and retain each complete
// batch. These commands create only fresh objects inside the guarded trial.
export function gatewayVectors(){
 if(arguments.length)throw Error('Fixed gateway controls only');
 const rows=[],catalog=h2Examples();
 const add=(id,commands)=>rows.push(Object.freeze({id,commands:Object.freeze(commands)}));
 for(const group of ['clear','bridge']){
  const service=key=>{
   const row=catalog.find(r=>r.id===group+'-'+key);
   return row.text.replaceAll('h2lab_','qa_').trimEnd().split('\n').map(line=>{
    const [,kind,body]=/^(ltm (?:node|pool|profile client-ssl|virtual) \/Common\/qa_[a-z_]+) \{ (.*) \}$/.exec(line);
    return 'create '+kind+' '+body.replace('profiles {','profiles add {')
     .replace('members { /Common/qa_node:8443 { } }','members add { /Common/qa_node:8443 }');
   });
  };
  for(const key of ['standard','http','nohttp','gateway','front','both','server','reuse','reusefront',
   'reuseback','mrf','nomrf','mrfboth','mrfreuse','sni','fast'])add(group+'-'+key,service(key));
  if(group==='bridge')for(const key of ['stock','renegotiate','parent','parentenabled','parentinherit'])
   add(group+'-'+key,service(key));
 }
 const service=rows.find(r=>r.id==='bridge-standard').commands;
 const remove=['virtual /Common/qa_vip','profile client-ssl /Common/qa_client','pool /Common/qa_pool','node /Common/qa_node']
  .map(v=>'delete ltm '+v);
 add('undo-complete',[...service,...remove]);
 add('undo-attached',[...service,remove[1]]);
 add('undo-wrong-order',[...service,remove[1],remove[0],remove[2],remove[3]]);
 add('undo-no-profile',[...service,remove[0],remove[2],remove[3]]);
 return Object.freeze(rows);
}
