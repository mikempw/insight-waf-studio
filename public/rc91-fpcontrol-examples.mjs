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

export function fpcontrolPair(text){
 const rows=fpcontrolExamples(),row=rows.find(r=>r.text===text);
 if(!row)return null;
 const {group,id}=row,key=id.slice(group.length+1);
 const client=group==='terminating'||group==='bridge';
 if(['standard','cookie','stock','stock-udp','stock-reuse'].includes(key)||
    (key==='h2cookie'&&client)||(group==='clear'&&['fast-cookie','udp-fast'].includes(key)))return null;
 const udp=key.startsWith('udp-');
 const stock=key.startsWith('stock-');
 const cookie=text.includes('persist {');
 const h2=key.includes('h2');
 const target=udp&&group==='clear'?'udp-fast':h2&&client?'h2cookie':cookie?'cookie':stock?'stock':'standard';
 const advice=[
  target==='udp-fast'?'Remove the overlapping UDP profile. This comparison retains UDP and FastL4.':
   h2&&client?'Use a dedicated client TLS profile with renegotiation disabled. This example includes cookie persistence.':
   h2?'Compare HTTP with cookie persistence without HTTP/2. Client HTTP/2 requires a compatible client TLS profile.':
   'Compare a single standard TCP profile with HTTP on both sides. Check connection handling and HTTP support.',
  udp&&target!=='udp-fast'?'Switching UDP to TCP changes the service protocol. Confirm both endpoints support TCP.':'',
  key==='stock-overlap'?'The comparison uses a dedicated client TLS profile with renegotiation disabled.':'',
  'Verify application behavior before use.'
 ].filter(Boolean).join(' ');
 return [advice,rows.find(r=>r.id===group+'-'+target).text];
}
