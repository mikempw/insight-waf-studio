import {h2routerExamples} from './rc91-h2router-examples.mjs';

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

export function h2Pair(text){
 const rows=h2Examples(),row=rows.find(r=>r.text===text);
 if(!row)return null;
 const {group,id}=row,key=id.slice(group.length+1);
 const encrypted=group==='terminating'||group==='bridge';
 const same=name=>rows.find(r=>r.id===group+'-'+name).text;
 if(['reusefront','reuseback'].includes(key)){
  return encrypted?['Apply OneConnect on both sides of the listener.',same('reuse')]:
   ['Use OneConnect on both sides. This example also removes HTTP/2 because there is no client TLS profile.',same('reusehttp')];
 }
 if(['mrf','nomrf','mrfboth','mrfserver','mrfreuse'].includes(key)){
  const intro='Remove the unsupported virtual server property. ';
  if(key==='nomrf')return [intro+(encrypted?'Keep the working client HTTP/2 and TLS settings.':'Use HTTP without HTTP/2 on this non-terminating listener.'),same(encrypted?'standard':'http')];
  const router=h2routerExamples().find(r=>r.id===group+(encrypted?'-routerstandard':'-routerhttp'));
  const reuse=key==='mrfreuse'?' Remove OneConnect.':'';
  return [intro+'Attach /Common/httprouter on both sides.'+reuse+
   (encrypted?' Use HTTP/2 on the client side only.':' This comparison keeps HTTP and removes HTTP/2 because there is no client SSL profile.'),router.text];
 }
 if(!encrypted){
  if(['http','reusehttp','reuseonly'].includes(key))return null;
  const advice=key==='udp'||key==='fast'?'Use a standard TCP transport. ':'';
  return [advice+'This comparison keeps the TLS direction and uses HTTP without HTTP/2. For client HTTP/2 compare a dedicated client SSL profile with renegotiation disabled.',
   same(key==='reuse'?'reusehttp':'http')];
 }
 const advice={
  nohttp:'Attach HTTP on both sides alongside the client HTTP/2 profile.',
  gateway:'Extend HTTP processing to the client side too.',
  front:'Extend HTTP processing to the server side too.',
  server:'Move HTTP/2 to the client side. Verify the origin protocol separately.',
  back:'Attach HTTP on both sides and move HTTP/2 to the client side.',
  plain:'Include HTTP on both sides alongside the HTTP/2 profile.',
  udp:'Use TCP on the virtual server and attach the TCP profile.',
  fast:'Replace FastL4 with TCP for this HTTP/2 example.',
  parentinherit:'Disable renegotiation on the parent that supplies the TLS settings.',
  parentenabled:'Disable renegotiation on the parent that supplies the TLS settings.',
  stock:'Use a dedicated client SSL profile with renegotiation disabled.',
  inherit:'Set renegotiation to disabled on the client SSL profile.',
  renegotiate:'Disable TLS renegotiation on the client SSL profile.',
  stockboth:'Use a dedicated client SSL profile with renegotiation disabled.',
  stockserver:'Use a dedicated client SSL profile with renegotiation disabled and move HTTP/2 to the client side.'
 };
 if(!Object.hasOwn(advice,key))return null;
 return [advice[key],same(key.startsWith('parent')?'parent':['stockboth','plain'].includes(key)?'both':'standard')];
}
