// Fixed synthetic controls. No credentials, application data or device exports.
export function h2Examples(){
 if(arguments.length)throw Error('Fixed examples only');
 const rows=[];
 for(const group of ['clear','terminating','bridge','origin']){
  const client=['terminating','bridge'].includes(group),server=['origin','bridge'].includes(group);
  const add=(key,label,{tcp='tcp',http='all',h2='clientside',one=null,mrf=null,sni=false,ssl='disabled',transport='tcp',extra=null,parent=false}={})=>{
   const lines=[
    'ltm node /Common/h2lab_node { address 192.0.2.185 }',
    'ltm pool /Common/h2lab_pool { members { /Common/h2lab_node:8443 { } } monitor /Common/tcp }'
   ];
   const profiles=[];
   const use=(name,side)=>{if(name&&side)profiles.push('/Common/'+name+' { '+(side==='implicit'?'':'context '+side+' ')+'}')};
   use(tcp,'implicit');
   use('http',http);
   use('http2',h2);
   use('oneconnect',one);
   if(client){
    if(ssl!=='stock')lines.push('ltm profile client-ssl /Common/h2lab_client { defaults-from /Common/clientssl'+
     (ssl==='inherit'?'':' renegotiation '+ssl)+' }');
    if(parent){
     lines.push(lines.pop().replace('h2lab_client','h2lab_parent'));
     lines.push('ltm profile client-ssl /Common/h2lab_client { defaults-from /Common/h2lab_parent }');
    }
    use(ssl==='stock'?'clientssl':'h2lab_client','clientside');
   }
   if(server)use('serverssl','serverside');
   if(extra)use(extra,'implicit');
   lines.push('ltm virtual /Common/h2lab_vip { destination /Common/198.51.100.185:443 ip-protocol '+transport+
    ' pool /Common/h2lab_pool profiles { '+profiles.join(' ')+' }'+(mrf?' http-mrf-routing '+mrf:'')+
    (sni?' serverssl-use-sni enabled':'')+' source-address-translation { type automap } }');
   rows.push(Object.freeze({id:group+'-'+key,group,label,text:lines.join('\n')+'\n'}));
  };
  add('standard','Client HTTP/2 with HTTP on both sides');
  add('http','HTTP without HTTP/2',{h2:null});
  add('nohttp','Remove the HTTP profile',{http:null});
  add('gateway','HTTP on the server side only',{http:'serverside'});
  add('front','HTTP on the client side only',{http:'clientside'});
  add('implicit','Unspecified HTTP/2 context',{h2:'implicit'});
  add('both','HTTP/2 on both sides',{h2:'all'});
  add('server','HTTP/2 on the server side',{h2:'serverside'});
  add('back','Server HTTP/2 without HTTP',{h2:'serverside',http:null});
  add('plain','Both sides without HTTP',{h2:'all',http:null});
  add('reuse','Add OneConnect',{one:'implicit'});
  add('reusefront','OneConnect on the client side',{one:'clientside'});
  add('reuseback','OneConnect on the server side',{one:'serverside'});
  add('reuseonly','OneConnect without HTTP or HTTP/2',{one:'implicit',http:null,h2:null});
  add('reusehttp','HTTP with OneConnect',{one:'implicit',h2:null});
  add('mrf','Enable HTTP message routing',{mrf:'enabled'});
  add('nomrf','Disable HTTP message routing',{mrf:'disabled'});
  add('mrfboth','Message routing and HTTP/2 on both sides',{mrf:'enabled',h2:'all'});
  add('mrfserver','Message routing and server HTTP/2',{mrf:'enabled',h2:'serverside'});
  add('mrfreuse','Combine message routing with OneConnect',{mrf:'enabled',one:'implicit'});
  add('sni','Enable upstream SNI selection',{sni:true});
  add('udp','UDP transport with HTTP/2',{tcp:'udp',transport:'udp'});
  add('fast','FastL4 transport with HTTP/2',{tcp:'fastL4'});
  add('security','Add web security processing',{extra:'websecurity'});
  if(client){
   add('parent','Parent disables renegotiation',{parent:true});
   add('parentinherit','Parent uses default renegotiation',{parent:true,ssl:'inherit'});
   add('parentenabled','Parent enables renegotiation',{parent:true,ssl:'enabled'});
   add('stock','Built-in client SSL profile',{ssl:'stock'});
   add('inherit','Inherited TLS renegotiation',{ssl:'inherit'});
   add('renegotiate','Enable TLS renegotiation',{ssl:'enabled'});
   add('stockboth','Built-in client SSL and HTTP/2 on both sides',{ssl:'stock',h2:'all'});
   add('stockserver','Built-in client SSL and server HTTP/2',{ssl:'stock',h2:'serverside'});
   add('stockhttp','Built-in client SSL with HTTP only',{ssl:'stock',h2:null});
  }
 }
 return Object.freeze(rows);
}
