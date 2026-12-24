// Fixed documentation addresses. No user commands or outcome data.
export function selectionExamples(){
 const cases=[];
 const add=(id,a,b)=>{
  const body=[];
  if(a.scope||b.scope){
   body.push('net vlan /Common/steer91_blue { tag 1701 }',
    'net vlan /Common/steer91_green { tag 1702 }');
  }
  for(const [i,side] of ['a','b'].entries()){
   const name='/Common/steer91_'+side;
   const ip='192.0.2.'+(81+i);
   body.push('ltm node '+name+' { address '+ip+' }',
    'ltm pool '+name+'_pool { members { '+name+':8443 { address '+ip+' } } }');
  }
  for(const [side,v] of [['a',a],['b',b]]){
   const name='/Common/steer91_'+side;
   const protocol=v.proto??'tcp';
   const fields=['destination /Common/'+(v.dest??'198.51.100.91')+':'+(v.port??443)];
   if(v.mask)fields.push('mask '+v.mask);
   if(v.src)fields.push('source '+v.src);
   if(protocol)fields.push('ip-protocol '+protocol);
   fields.push('pool '+name+'_pool');
   if(['tcp','udp'].includes(protocol))fields.push('profiles { /Common/'+protocol+' { } }');
   if(v.scope){
    const names=v.scope.slice(1).split('').map(k=>'/Common/steer91_'+(k==='b'?'blue':'green'));
    fields.push('vlans { '+names.join(' ')+' }');
    if(v.scope[0]!=='?')fields.push('vlans-'+(v.scope[0]==='+'?'enabled':'disabled'));
   }
   if(v.disabled)fields.push('disabled');
   body.push('ltm virtual '+name+'_vip { '+fields.join(' ')+' }');
  }
  cases.push(Object.freeze({id,text:body.join('\n')+'\n'}));
 };
 const narrow={src:'192.0.2.0/25'},wide={src:'192.0.2.0/24'},other={src:'192.0.2.128/25'};
 const anyPort={port:0},subnet={dest:'198.51.100.0',mask:'255.255.255.0'};
 const all={dest:'0.0.0.0',mask:'0.0.0.0'};
 for(const [name,a,b] of [
  ['same',{},{}],['port',{},{port:8443}],['address',{},{dest:'198.51.100.92'}],
  ['protocol',{},{proto:'udp'}],['disabled',{},{disabled:true}],
  ['explicit-default',{},{src:'0.0.0.0/0'}],['source',{},narrow],['nested',wide,narrow],
  ['nested-reversed',narrow,wide],['disjoint',narrow,other],['same-source',wide,wide],
  ['host-bits',wide,{src:'192.0.2.3/24'}],['prefix-overflow',{},{src:'192.0.2.0/33'}],
  ['wild-port',anyPort,{}],['duplicate-wild-port',anyPort,anyPort],
  ['wild-port-source',{}, {...anyPort,...narrow}],['wild-address',all,{}],
  ['wild-address-port',{...all,...anyPort},{}],['duplicate-wild-address',all,all],
  ['subnet',subnet,{}],['duplicate-subnet',subnet,subnet],
  ['subnet-source',subnet,narrow],['network-host-bits',{},{dest:'198.51.100.92',mask:'255.255.255.0'}],
  ['full-mask',{},{mask:'255.255.255.255'}],['protocol-any',{},{proto:'any'}],
  ['protocol-implicit',{},{proto:''}],['same-implicit',{proto:''},{proto:''}],
  ['rd-host-bits',wide,{src:'192.0.2.3%0/24'}],['rd-network',wide,{src:'192.0.2.0%0/24'}],
  ['rd-disjoint',narrow,{src:'192.0.2.128%0/25'}],['rd-single-host-bits',{port:8443},{src:'192.0.2.3%0/24'}],
  ['https-alias',{},{port:'https'}],['https-split',{port:8443},{port:'https'}],
  ['vlan-implicit-port',{port:8443},{scope:'?b'}],['vlan-include-port',{port:8443},{scope:'+b'}],
  ['any-explicit-implicit',{proto:'any'},{proto:''}]
 ])add(name,a,b);
 for(const [left,right] of [['+b','+b'],['+b','+g'],['+b','+bg'],['+bg','+gb'],['+b','-b'],
  ['+b','-g'],['+bg','-b'],['-b','-g'],['-b','-b'],['-bg','+bg'],['+g','-bg'],
  [null,'+b'],[null,'-b'],['?b','+b'],['?b','+g'],['?b','-b']]){
  const name='vlan-'+(left??'all')+'-'+right;
  for(const [variant,first,second] of [['same',{},{}],['nested',wide,narrow],['split',narrow,other],['protocol',{},{proto:'udp'}]]){
   add(name+'-'+variant,{scope:left,...first},{scope:right,...second});
  }
 }
 return Object.freeze(cases);
}
