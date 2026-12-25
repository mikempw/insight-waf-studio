// Holdout for transport-only services and inherited HTTP declarations.
import {h2Examples} from './rc91-h2-examples.mjs';

export function h2extraExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 const source=h2Examples(),rows=[];
 for(const group of ['clear','bridge']){
  const service=id=>source.find(r=>r.id===group+'-'+id).text.replaceAll('h2lab_','h2extra_');
  const add=(key,text)=>rows.push(Object.freeze({id:group+'-'+key,group,text}));
  const listen=(tcp,profiles)=>service('http').replace('ip-protocol tcp','ip-protocol '+(tcp==='udp'?'udp':'tcp'))
   .replace('/Common/tcp { } /Common/http { context all }','/Common/'+tcp+' { }'+(profiles?' '+profiles:''));
  const use=(kind,context)=>'/Common/'+kind+' { context '+context+' }';
  add('http',service('http'));
  add('standard',service('standard'));
  for(const tcp of ['tcp','udp','fastL4']){
   add(tcp,listen(tcp));
   add(tcp+'-reuse',listen(tcp,use('oneconnect','all')));
   add(tcp+'-h2',listen(tcp,use('http2','clientside')));
   add(tcp+'-both',listen(tcp,use('http2','all')));
  }
  for(const side of ['clientside','serverside'])add('reuse-'+side,listen('tcp',use('oneconnect',side)));
  for(const id of ['both','implicit','server']){
   add('sni-'+id,service(id).replace(' source-address-translation ',' serverssl-use-sni enabled source-address-translation '));
  }
  const parent='ltm profile http /Common/h2extra_root { defaults-from /Common/http }\n';
  const child='ltm profile http /Common/h2extra_leaf { defaults-from /Common/h2extra_root }\n';
  for(const id of ['standard','http']){
   for(const late of [false,true]){
    const text=service(id).replace('/Common/http { context all }','/Common/h2extra_leaf { context all }')
     .replace('ltm virtual ',(late?child+parent:parent+child)+'ltm virtual ');
    add('chain-'+id+(late?'-late':'-early'),text);
   }
  }
 }
 return Object.freeze(rows);
}
