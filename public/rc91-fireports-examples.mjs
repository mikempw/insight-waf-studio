// Declarative, isolated merge examples only. The listener is never installed.
export function fireportsExamples(){
 const rows=[],p='/Common/ports91_';
 for(const group of ['enforced','staged','udp','waf']){
  const v6=group==='staged',udp=group==='udp',waf=group==='waf';
  const protocol=udp?'udp':'tcp',port=udp?53:waf?443:80;
  const source=v6?'2001:db8:5::8':'192.0.2.8',target=v6?'2001:db8:6::98':'198.51.100.98';
  const backend=v6?'2001:db8:7::81':'192.0.2.81';
  const range=(port-1)+'-'+(port+1);
  const literal=n=>'ports { '+n+' }';
  const named=label=>'port-lists { '+p+label+' }';
  const add=(key,{src='50000',dst=port,definition,reference,linked,late,missing,first=false}={})=>{
   const lines=[
    'ltm node '+p+'node { address '+backend+' }',
    'ltm pool '+p+'pool { members { '+p+'node:8080 { address '+backend+' } } monitor /Common/'+(udp?'udp':'http')+' }'
   ];
   const declared='security firewall port-list '+p+'ports { '+literal(definition)+' }';
   if(definition&&!late)lines.push(declared);
   const ref=named(missing?'absent':'ports');
   const client=reference==='source'?ref:literal(src);
   const service=reference==='destination'?ref:reference==='block'?named('ports { }'):literal(dst);
   const match='clients { action accept ip-protocol '+protocol+' source { addresses { '+source+' } '+client+' } destination { '+service+' } }';
   const fallback='otherwise { action drop ip-protocol '+protocol+' }';
   let rules=first?fallback+' '+match:match+' '+fallback;
   if(linked){
    lines.push('security firewall rule-list '+p+'list { rules { '+rules+' } }');
    rules='apply_list { rule-list '+p+'list }';
   }
   lines.push('security firewall policy '+p+'filter { rules { '+rules+' } }');
   if(definition&&late)lines.push(declared);
   const profiles=udp?['/Common/udp { }']:['/Common/tcp { }','/Common/http { }'];
   const options=['destination /Common/'+target+(v6?'.':':')+port,'ip-protocol '+protocol,'pool '+p+'pool',
    (v6?'fw-staged-policy ':'fw-enforced-policy ')+p+'filter'];
   if(waf){
    lines.push('asm policy '+p+'guard { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }',
     'ltm policy '+p+'protect { controls { asm } requires { http } rules { inspect { ordinal 0 actions { 0 { asm enable policy '+p+'guard } } } } strategy /Common/first-match }');
    options.push('policies { '+p+'protect { } }');
    profiles.push('/Common/clientssl { context clientside }','/Common/websecurity { }');
   }
   options.push('profiles { '+profiles.join(' ')+' }');
   lines.push('ltm virtual '+p+'vip { '+options.join(' ')+' }');
   rows.push(Object.freeze({id:group+'-'+key,text:lines.join('\n')+'\n'}));
  };
  add('exact');
  add('source-miss',{src:50001});
  add('destination-miss',{dst:port+1});
  add('range',{src:'49999-50001',dst:range});
  add('range-low',{src:'50000-50100',dst:port+'-'+(port+2)});
  add('range-high',{src:'49900-50000',dst:(port-2)+'-'+port});
  add('range-miss',{src:'50001-50100',dst:range});
  add('multiple',{src:'49990 50000',dst:port+' '+(port+1)});
  add('reverse',{dst:(port+1)+'-'+(port-1)});
  add('overflow',{src:65536});
  add('zero',{dst:0});
  add('service',{dst:udp?'domain':waf?'https':'http'});
  add('first-drop',{first:true});
  add('linked',{linked:true});
  add('list',{definition:port,reference:'destination'});
  add('source-list',{definition:50000,reference:'source'});
  add('list-range',{definition:range,reference:'destination'});
  add('list-block',{definition:port+' { }',reference:'destination'});
  add('ref-block',{definition:port,reference:'block'});
  add('blocks',{definition:port+' { }',reference:'block'});
  add('linked-list',{definition:port,reference:'destination',linked:true});
  add('late-list',{definition:port,reference:'destination',linked:true,late:true});
  add('missing-list',{missing:true,reference:'destination'});
  add('broken-reference',{definition:port,reference:'destination',missing:true});
 }
 return Object.freeze(rows);
}
