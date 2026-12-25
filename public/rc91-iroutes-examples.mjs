// Literal, bounded examples. The application never runs a Tcl interpreter.
const conditions={
 client:null,request:null,path:'[HTTP::path] starts_with "/shop"',
 host:'[HTTP::host] eq "shop.example.invalid"'
};
export function iroutesExamples(){
 if(arguments.length)throw Error('Fixed service examples only');
 const rows=[];
 for(const [group,condition] of Object.entries(conditions)){
  const event=group==='client'?'CLIENT_ACCEPTED':'HTTP_REQUEST';
  function add(key,label,{ssl='',http='both',transport='tcp',protocol='tcp',binding='choose',
   action='shop',fallback='main',member='same',monitor='http',duplicate=false}={}){
   const lines=[];
   for(const [i,side] of ['main','shop'].entries()){
    const obj='/Common/ir91_'+side,ip='192.0.2.'+(81+i);
    const addr=member==='same'||i===0?ip:'192.0.2.83';
    lines.push('ltm node '+obj+'_node { address '+ip+' }',
     'ltm pool '+obj+' { members { '+obj+'_node:8080 { address '+addr+' } } monitor /Common/'+(i?monitor:'http')+' }');
   }
   const select='pool /Common/ir91_'+action;
   const body=condition?'if { '+condition+' } { '+select+' }':select;
   lines.push('ltm rule /Common/ir91_choose {\n    when '+event+' { '+body+' }\n}');
   const profiles=['/Common/'+transport+' { }'];
   if(http)profiles.push('/Common/http { '+(http==='both'?'':'context '+http+' ')+'}');
   if(ssl)profiles.push('/Common/clientssl { context '+ssl+' }');
   const target='/Common/198.51.100.98:'+(ssl?'443':'80');
   const options=['destination '+target,'ip-protocol '+protocol];
   if(fallback)options.push('pool /Common/ir91_'+fallback);
   options.push('profiles { '+profiles.join(' ')+' }');
   if(binding)options.push('rules { /Common/ir91_'+binding+(duplicate?' /Common/ir91_'+binding:'')+' }');
   lines.push('ltm virtual /Common/ir91_vip { '+options.join(' ')+' }');
   rows.push(Object.freeze({group,key,id:group+'-'+key,label,text:lines.join('\n')+'\n'}));
  }
  add('standard','HTTP with a default pool');
  add('https','HTTPS with a client SSL profile',{ssl:'clientside'});
  add('client-http','Client-side HTTP only',{http:'clientside'});
  add('server-http','Server-side HTTP only',{http:'serverside'});
  add('explicit-http','Explicit HTTP on both sides',{http:'all'});
  add('no-http','TCP without HTTP',{http:''});
  add('tls-no-http','TLS without HTTP',{http:'',ssl:'clientside'});
  add('bad-tls','Client SSL attached server-side',{ssl:'serverside'});
  add('udp','UDP without HTTP',{transport:'udp',protocol:'udp',http:''});
  add('udp-http','UDP with HTTP',{transport:'udp',protocol:'udp'});
  add('wrong-transport','UDP profile on a TCP listener',{transport:'udp'});
  add('fast','FastL4 without HTTP',{transport:'fastL4',http:''});
  add('fast-http','FastL4 with HTTP',{transport:'fastL4'});
  add('no-default','No default pool',{fallback:''});
  add('same-pool','Rule and default select the same pool',{action:'main'});
  add('missing-default','Default pool is absent',{fallback:'absent'});
  add('missing-pool','Rule selects an absent pool',{action:'absent'});
  add('missing-rule','Attached rule name is absent',{binding:'absent'});
  add('detached-tcp','Rule detached from TCP without HTTP',{binding:'',http:''});
  add('duplicate','Attach the rule twice',{duplicate:true});
  add('detached','Rule declared without attachment',{binding:''});
  add('detached-pool','Unattached rule selects an absent pool',{binding:'',action:'absent'});
  add('member','Selected member address differs from its node',{member:'other'});
  add('monitor','Selected pool monitor is absent',{monitor:'ir91_absent'});
 }
 return Object.freeze(rows);
}
