// Reserved example networks with unbound VLANs. Complete declarations
// only. Do not install these examples on connected appliances.
export function gatewaysExamples(){
 if(arguments.length)throw Error('Fixed gateway services only');
 const rows=[];
 for(const group of ['http','https']){
  function add(key,label,{tag=2812,back='198.51.100.1/24',link='inside',gw='198.51.100.2',
   network='203.0.113.0/24',extra='',nodeA='203.0.113.11',nodeB='203.0.113.131',monitor='http',
   source='192.0.2.0/24',vlan='outside',translation='automap',pool='origin',enabled=true,
   http=true,badTransport=false}={}){
   const lines=['net vlan /Common/gw91_outside { tag 2811 }'];
   if(tag)lines.push('net vlan /Common/gw91_inside { tag '+tag+' }');
   lines.push('net self /Common/gw91_front { address 192.0.2.1/24 vlan /Common/gw91_outside allow-service none }');
   if(back)lines.push('net self /Common/gw91_back { address '+back+' vlan /Common/gw91_'+link+' allow-service none }');
   if(network)lines.push('net route /Common/gw91_primary { network '+network+' gw '+gw+' }');
   if(extra)lines.push('net route /Common/gw91_secondary { network '+extra+' }');
   const members=[];
   for(const [name,ip] of [['a',nodeA],['b',nodeB]]){
    const node='/Common/gw91_'+name;
    lines.push('ltm node '+node+' { address '+ip+' }');
    members.push(node+':8080 { address '+ip+' }');
   }
   lines.push('ltm pool /Common/gw91_origin { members { '+members.join(' ')+' } monitor /Common/'+monitor+' }');
   const profiles=[badTransport?'/Common/udp { }':'/Common/tcp { }'];
   if(http)profiles.push('/Common/http { }');
   if(group==='https')profiles.push('/Common/clientssl { context clientside }');
   const settings=['destination /Common/192.0.2.91:'+(group==='https'?443:80),'source '+source,
    'ip-protocol tcp','pool /Common/gw91_'+pool,'profiles { '+profiles.join(' ')+' }'];
   if(translation)settings.push('source-address-translation { type '+translation+' }');
   settings.push('vlans { /Common/gw91_'+vlan+' }',enabled?'vlans-enabled':'vlans-disabled');
   lines.push('ltm virtual /Common/gw91_vip { '+settings.join(' ')+' }');
   rows.push(Object.freeze({id:group+'-'+key,group,key,label,text:lines.join('\n')+'\n'}));
  }
  add('standard','Two members through a server-side gateway');
  add('connected','Two directly connected members',{network:'',nodeA:'198.51.100.11',nodeB:'198.51.100.131'});
  add('mixed','One connected member and one routed member',{nodeA:'198.51.100.11'});
  add('no-route','Omit the backend route',{network:''});
  add('lower','Route covers only member A',{network:'203.0.113.0/25'});
  add('upper','Route covers only member B',{network:'203.0.113.128/25'});
  add('split','Separate gateways for each half',{network:'203.0.113.0/25',extra:'203.0.113.128/25 gw 198.51.100.3'});
  add('specific','More specific route for B',{extra:'203.0.113.128/25 gw 198.51.100.3'});
  add('specific-front','More specific route through client VLAN',{extra:'203.0.113.128/25 gw 192.0.2.2'});
  add('tie','Two routes for the same network',{extra:'203.0.113.0/24 gw 198.51.100.3'});
  add('front','Gateway on the client network',{gw:'192.0.2.2'});
  add('self','Self IP as next hop',{gw:'198.51.100.1'});
  add('outside','Gateway outside both self networks',{gw:'198.18.0.2'});
  add('recursive','Gateway inside the routed network',{gw:'203.0.113.2'});
  add('network','Next hop is the network address',{gw:'198.51.100.0'});
  add('broadcast','Next hop is the broadcast address',{gw:'198.51.100.255'});
  add('host-bits','Route with host bits set',{network:'203.0.113.11/24'});
  add('direct-route','Route overlaps the connected network',{network:'192.0.2.0/24'});
  add('back-missing','Omit the server self IP',{back:''});
  add('back-mask','Server self IP excludes the gateway',{back:'198.51.100.129/25'});
  add('back-client','Both self IPs on the client VLAN',{link:'outside'});
  add('back-vlan','Self IP references missing VLAN',{link:'absent'});
  add('vlan-missing','Omit the server VLAN',{tag:0});
  add('tag','Both VLANs share a tag',{tag:2811});
  add('ingress','Listener restricted to server VLAN',{vlan:'inside'});
  add('excluded','Client VLAN excluded from listener',{enabled:false});
  add('vip-vlan','Listener VLAN is absent',{vlan:'absent'});
  add('source','Unaligned listener source',{source:'192.0.2.9/24'});
  add('none','Source translation explicitly disabled',{translation:'none'});
  add('implicit','Source translation omitted',{translation:''});
  add('snat','SNAT without a translation pool',{translation:'snat'});
  add('wrong-transport','UDP profile on a TCP listener',{badTransport:true});
  add('pool','Listener pool is absent',{pool:'absent'});
  add('monitor','Backend monitor is absent',{monitor:'gw91_absent'});
  add('duplicate','Two nodes with the same address',{nodeB:'203.0.113.11'});
  add('no-http','Transport without HTTP parsing',{http:false});
 }
 return Object.freeze(rows);
}
