// One synthetic backend and service address. No probe claims application
// health. Change the profile stack independently from the TLS direction.
export function fastpathExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 const rows=[];
 for(const group of ['clear','terminating','bridge','origin']){
  for(const [transport,proto,profile,title] of [
   ['tcp','tcp','tcp','TCP'],['udp','udp','udp','UDP'],
   ['fasttcp','tcp','fastL4','FastL4 over TCP'],['fastudp','udp','fastL4','FastL4 over UDP']
  ]){
   for(const [key,label,extra] of [
    ['plain','Transport only',[]],['http','HTTP',['http']],
    ['reuse','OneConnect',['oneconnect']],['shared','HTTP and OneConnect',['http','oneconnect']],
    ['h2','HTTP with client HTTP/2',['http','http2']],['router','HTTP with router',['http','httprouter']]
   ]){
    const lines=[
     'ltm node /Common/fplab_node { address 192.0.2.186 }',
     'ltm pool /Common/fplab_pool { members { /Common/fplab_node:443 { } } }'
    ];
    const profiles=['/Common/'+profile+' { }',...extra.map(n=>'/Common/'+n+' { context '+(n==='http2'?'clientside':'all')+' }')];
    if(group==='bridge'||group==='terminating'){
     lines.push('ltm profile client-ssl /Common/fplab_client { defaults-from /Common/clientssl renegotiation disabled }');
     profiles.push('/Common/fplab_client { context clientside }');
    }
    if(group==='bridge'||group==='origin')profiles.push('/Common/serverssl { context serverside }');
    lines.push('ltm virtual /Common/fplab_vip { destination /Common/198.51.100.186:443 ip-protocol '+proto+
     ' pool /Common/fplab_pool profiles { '+profiles.join(' ')+' } source-address-translation { type automap } }');
    rows.push(Object.freeze({id:group+'-fp-'+transport+'-'+key,group,label:title+' · '+label,text:lines.join('\n')+'\n'}));
   }
  }
 }
 return Object.freeze(rows);
}

export function fastpathPair(text){
 const rows=fastpathExamples(),row=rows.find(r=>r.text===text);
 if(!row)return null;
 const {group,id}=row;
 const [, ,transport,kind]=id.split('-');
 const fast=transport.startsWith('fast'),udp=transport.endsWith('udp');
 const client=group==='terminating'||group==='bridge';
 if(!fast&&!udp&&(client||kind!=='h2'))return null;
 if(group==='clear'&&(kind==='plain'||(transport==='fasttcp'&&kind==='http')))return null;
 if(group!=='clear'&&transport==='udp'&&kind!=='h2')return null;
 const fallback=kind==='h2'&&!client;
 const target=group+'-fp-tcp-'+(fallback?'http':kind);
 const advice=[
  fast?'Replace FastL4 with the standard TCP profile for this stack.':'Compare the standard TCP listener.',
  udp?'Switching UDP to TCP changes the service protocol. Confirm both endpoints support TCP.':'',
  fallback?'This example uses HTTP without HTTP/2. Client HTTP/2 needs a compatible client TLS configuration.':'',
  'Verify traffic before use.'
 ].filter(Boolean).join(' ');
 return [advice,rows.find(r=>r.id===target).text];
}
