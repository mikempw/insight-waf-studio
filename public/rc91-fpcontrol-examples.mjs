import {fastpathExamples} from './rc91-fastpath-examples.mjs';

// Probe which side supplies SSL independently from TCP profile overlap.
// These declarations never contain customer objects, keys or device addresses.
export function fpcontrolExamples(){
 if(arguments.length)throw Error('Fixed controls only');
 const rows=[],inputs=fastpathExamples();
 for(const group of ['clear','terminating','bridge','origin']){
  const profile=key=>inputs.find(r=>r.id===group+'-fp-'+key).text.replaceAll('fplab_','fpcontrol_');
  const add=(key,text)=>rows.push(Object.freeze({id:group+'-'+key,group,text}));
  const attach=(text,extra)=>text.replace(' profiles { ',' profiles { /Common/'+extra+' { } ');
  const stock=text=>text.replace(/^ltm profile client-ssl .*\n/m,'').replace('/Common/fpcontrol_client { context clientside }','/Common/clientssl { context clientside }');
  const cookie=text=>text.replace(' source-address-translation ',' persist { /Common/cookie { default yes } } source-address-translation ');
  const tcp=profile('tcp-http'),fast=profile('fasttcp-http'),udp=profile('udp-plain');
  add('standard',tcp);
  add('cookie',cookie(tcp));
  add('h2cookie',cookie(profile('tcp-h2')));
  add('overlap',attach(profile('tcp-plain'),'fastL4'));
  add('reverse',attach(profile('fasttcp-plain'),'tcp'));
  add('http-overlap',attach(tcp,'fastL4'));
  add('overlap-cookie',cookie(attach(tcp,'fastL4')));
  add('fast-cookie',cookie(fast));
  add('http-back',fast.replace('context all','context serverside'));
  add('http-front',fast.replace('context all','context clientside'));
  add('split-overlap',attach(tcp,'fastL4').replace('tcp { }','tcp { context clientside }').replace('fastL4 { }','fastL4 { context serverside }'));
  add('udp-overlap',attach(udp,'fastL4'));
  add('udp-fast',profile('fastudp-plain'));
  if(['terminating','bridge'].includes(group)){
   add('stock',stock(tcp));
   add('stock-h2',stock(profile('tcp-h2')));
   add('stock-h2cookie',cookie(stock(profile('tcp-h2'))));
   add('stock-fast',stock(profile('fasttcp-plain')));
   add('stock-http',stock(fast));
   add('stock-udp',stock(udp));
   add('stock-reuse',stock(profile('udp-reuse')));
   add('stock-overlap',cookie(stock(attach(tcp,'fastL4'))));
  }
 }
 return Object.freeze(rows);
}
