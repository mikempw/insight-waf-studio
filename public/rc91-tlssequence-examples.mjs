// Counterfactuals for the staged batch versus the initially rejected merge.
// Apply the full cross product so each difference can be tested in isolation.
import {tlsparentExamples} from './rc91-tlsparent-examples.mjs';

export function tlssequenceExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 const catalog=tlsparentExamples(),rows=[];
 for(const group of ['client','server']){
  const baseline=catalog.find(r=>r.id===group+'-parent').text.replaceAll('base91_','seq91_');
  const add=(key,text)=>rows.push(Object.freeze({id:group+'-'+key,group,text}));
  for(const order of ['early','late'])for(const http of [true,false])for(const automap of [true,false]){
   const lines=baseline.trimEnd().split('\n');
   if(order==='early')lines.splice(2,0,...lines.splice(4,1));
   let text=lines.join('\n')+'\n';
   if(!http)text=text.replace(' /Common/http { }','');
   if(!automap)text=text.replace(' source-address-translation { type automap }','');
   add(order+'-'+(http?'http':'tcp')+'-'+(automap?'auto':'direct'),text);
  }
  // Identical objects, contexts, fields and order as the staged service.
  for(const required of [true,false]){
   const type=group+'-ssl',ref='/Common/qa_tls_';
   add(required?'staged':'standard',[
    'ltm node /Common/qa_backend_a { address 192.0.2.81 }',
    'ltm pool /Common/qa_origin { members { /Common/qa_backend_a:8443 { } } monitor /Common/tcp }',
    'ltm profile '+type+' '+ref+'base { defaults-from /Common/'+group+'ssl sni-default true sni-require '+required+' }',
    'ltm profile '+type+' '+ref+'a { defaults-from '+ref+'base server-name shop.example.invalid }',
    'ltm profile '+type+' '+ref+'b { defaults-from '+ref+'base server-name api.example.invalid sni-default false sni-require false }',
    'ltm virtual /Common/qa_vip { destination /Common/198.51.100.91:443 ip-protocol tcp pool /Common/qa_origin profiles { /Common/tcp { context all } '+ref+'a { context '+group+'side } '+ref+'b { context '+group+'side } } }'
   ].join('\n')+'\n');
  }
 }
 return Object.freeze(rows);
}

export function tlssequencePair(text){
 const rows=tlssequenceExamples(),row=rows.find(r=>r.text===text);
 if(!row?.id.startsWith('client-late-'))return null;
 return ['Declare the client SSL parent before its children. Keep the HTTP and source translation settings unchanged.',
  rows.find(r=>r.id===row.id.replace('-late-','-early-')).text];
}
