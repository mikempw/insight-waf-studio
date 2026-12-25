// Fixed merge declarations only. Each policy selects between two real
// configuration objects. No request from the UI enters the VE trial.
export function methodsExamples(){
 const rows=[],prefix='/Common/method91_';
 for(const group of ['http','https','waf','secure']){
  const tls=['https','secure'].includes(group),waf=['waf','secure'].includes(group);
  const standard='http-method all equals values { POST }';
  const path='http-uri path starts-with values { /shop }';
  const host='http-host host equals values { shop.example.invalid }';
  function add(key,condition=standard,options={}){
   const lines=[];
   for(const [i,side] of ['main','shop'].entries()){
    const addr='192.0.2.'+(91+i),pool=prefix+side,node=pool+'_node';
    lines.push('ltm node '+node+' { address '+addr+' }',
     'ltm pool '+pool+' { members { '+node+':8080 { address '+addr+' } } monitor /Common/http }');
   }
   if(waf)lines.push('asm policy '+prefix+'guard { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }');
   const conditions=[condition,...(options.extra??[])].map((c,i)=>i+' { '+c+' }').join(' ');
   const action='forward select pool '+prefix+(options.absent?'absent':'shop');
   const actions=(waf?'0 { asm enable policy '+prefix+'guard } 1':'0')+' { '+action+' }';
   const fallback='otherwise { ordinal '+(options.first?0:1)+' actions { 0 { forward select pool '+prefix+'main } } }';
   const first='store { ordinal '+(options.first?1:0)+' conditions { '+conditions+' } actions { '+actions+' } }';
   lines.push('ltm policy '+prefix+'routes { controls { '+(waf?'asm ':'')+'forwarding } requires { http } rules { '+first+
    (options.fallback?' '+fallback:'')+' } strategy /Common/first-match }');
   const profiles=['/Common/tcp { }'];
   if(!options.noHttp)profiles.push('/Common/http { }');
   if(waf)profiles.push('/Common/websecurity { }');
   if(tls)profiles.push('/Common/clientssl { context clientside }');
   lines.push('ltm virtual '+prefix+'vip { destination /Common/198.51.100.99:'+(tls?443:80)+
    ' ip-protocol tcp pool '+prefix+'main profiles { '+profiles.join(' ')+' } policies { '+prefix+'routes { } } }');
   rows.push(Object.freeze({id:group+'-'+key,text:lines.join('\n')+'\n'}));
  }
  add('post');
  add('get','http-method all equals values { GET }');
  add('implicit','http-method all values { POST }');
  add('request','http-method request all equals values { POST }');
  add('bare','http-method equals values { POST }');
  add('several','http-method all equals values { POST PUT PATCH }');
  add('except','http-method all not equals values { GET HEAD }');
  add('lower','http-method all equals values { post }');
  add('sensitive','http-method all case-sensitive equals values { post }');
  add('insensitive','http-method all case-insensitive equals values { post }');
  add('custom','http-method all equals values { QATEST }');
  add('host',standard,{extra:[host]});
  add('path',standard,{extra:[path]});
  add('both',standard,{extra:[host,path]});
  add('fallback',standard,{fallback:true});
  add('first',standard,{fallback:true,first:true});
  add('proxy','http-method proxy-request all equals values { POST }');
  add('response','http-method response all equals values { POST }');
  add('empty','http-method all equals values { }');
  add('missing-values','http-method all equals');
  add('wrong-field','http-method path equals values { POST }');
  add('bad-operator','http-method all invalid values { POST }');
  add('no-http',standard,{noHttp:true});
  add('missing-pool',standard,{absent:true});
 }
 return Object.freeze(rows);
}
