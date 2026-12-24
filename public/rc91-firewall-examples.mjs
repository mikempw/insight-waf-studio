// Fixed services for paired validation-only checks. No device inputs.
export function firewallExamples(){
 const out=[];
 const prefix='/Common/fw91_';
 const literal='addresses { 192.0.2.8 }';
 const addressRef='address-lists { '+prefix+'clients }';
 for(const group of ['enforced','staged','waf']){
  const add=(key,x={})=>{
   const waf=group==='waf',staged=group==='staged';
   const lines=[
    'ltm node '+prefix+'node { address 192.0.2.81 }',
    'ltm pool '+prefix+'pool { members { '+prefix+'node:8080 { address 192.0.2.81 } } monitor /Common/http }'
   ];
   const scope=x.ref?addressRef:x.scope??literal;
   const addr='security firewall address-list '+prefix+'clients { addresses { '+(x.entries??'192.0.2.8')+' } }';
   if(x.ref&&x.ref!=='late')lines.push(addr);
   const action=x.action??'accept',protocol=x.protocol??'tcp';
   const filters=(scope?' source { '+(x.ref==='missing'?scope.replace('clients','clients_absent'):scope)+' }':'')+
    (x.dest?' destination { '+x.dest+' }':'')+(x.extra?' '+x.extra:'');
   const match='clients { action '+action+(protocol?' ip-protocol '+protocol:'')+filters+' }';
   const other='otherwise { action '+(x.fallback??'drop')+' ip-protocol tcp }';
   let rules=x.reverse?other+' '+match:x.one?match:match+' '+other;
   const list='security firewall rule-list '+prefix+'list { rules { '+rules+' } }';
   if(x.list){
    if(x.list!=='late')lines.push(list);
    rules='apply_list { rule-list '+prefix+(x.list==='missing'?'list_absent':'list')+' }';
   }
   const policy='security firewall policy '+prefix+'filter { rules { '+rules+' } }';
   if(!x.late)lines.push(policy);
   if(x.list==='late')lines.push(list);
   if(x.ref==='late')lines.push(addr);
   const opts=['destination /Common/198.51.100.98:'+(x.tls?443:80),'ip-protocol tcp','pool '+prefix+'pool'];
   const field=staged?'fw-staged-policy':'fw-enforced-policy';
   opts.push(field+' '+prefix+'filter'+(x.missing?'_absent':''));
   if(x.dual){
    if(x.dual!=='same')lines.push('security firewall policy '+prefix+'trial { rules { test { action drop ip-protocol tcp } } }');
    opts.push('fw-staged-policy '+prefix+(x.dual==='same'?'filter':x.dual==='missing'?'trial_absent':'trial'));
   }
   const profiles=['/Common/tcp { }','/Common/http { }'];
   if(x.tls)profiles.push('/Common/clientssl { context clientside }');
   if(waf){
    lines.push('asm policy '+prefix+'guard { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }',
     'ltm policy '+prefix+'protect { controls { asm } requires { http } rules { inspect { ordinal 0 actions { 0 { asm enable policy '+prefix+'guard } } } } strategy /Common/first-match }');
    profiles.push('/Common/websecurity { }');
    opts.push('policies { '+prefix+'protect { } }');
   }
   opts.push('profiles { '+profiles.join(' ')+' }');
   lines.push('ltm virtual '+prefix+'vip { '+opts.join(' ')+' }');
   if(x.late)lines.push(policy);
   out.push(Object.freeze({id:group+'-'+key,text:lines.join('\n')+'\n'}));
  };
  for(const [key,x] of [
   ['standard',{}],['https',{tls:true}],['missing-policy',{missing:true}],['https-missing-policy',{missing:true,tls:true}],
   ['late-policy',{late:true}],['reverse',{reverse:true}],['no-fallback',{one:true}],
   ['drop',{action:'drop',fallback:'accept'}],['reject',{action:'reject',fallback:'accept'}],
   ['decisive',{action:'accept-decisive'}],['invalid-action',{action:'invalid'}],
   ['udp',{protocol:'udp'}],['any',{protocol:'any'}],['implicit',{protocol:''}],
   ['invalid-protocol',{protocol:'invalid'}],
   ['disabled',{extra:'status disabled'}],['enabled',{extra:'status enabled'}],
   ['subnet',{scope:'addresses { 192.0.2.8/31 }'}],['noncanonical',{scope:'addresses { 192.0.2.9/31 }'}],
   ['two-sources',{scope:'addresses { 192.0.2.8 192.0.2.9 }'}],['bad-address',{scope:'addresses { 192.0.2.999 }'}],
   ['bad-prefix',{scope:'addresses { 192.0.2.8/33 }'}],['source-port',{scope:literal+' ports { 8080 }'}],
   ['port',{dest:'ports { 80 }'}],['port-miss',{dest:'ports { 443 }'}],
   ['invalid-port',{dest:'ports { 65536 }'}],['destination',{dest:'addresses { 198.51.100.98 } ports { 80 }'}],
   ['list',{list:true}],['missing-list',{list:'missing'}],['late-list',{list:'late'}],
   ['address-list',{ref:true}],['missing-address-list',{ref:'missing'}],
   ['nested',{ref:true,list:true}],['nested-missing',{ref:'missing',list:true}],
   ['late-address-list',{ref:'late',list:true}],['nested-subnet',{ref:true,list:true,entries:'192.0.2.8/31'}],
   ['nested-bad-prefix',{ref:true,list:true,entries:'192.0.2.8/33'}]
  ])add(key,x);
  if(group!=='staged')for(const dual of ['different','same','missing'])add('dual-'+dual,{dual});
 }
 return Object.freeze(out);
}
