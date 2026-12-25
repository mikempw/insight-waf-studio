// IPv6 equivalents of the isolated HTTP and HTTPS service graphs.
// No VLAN has an interface. Never apply the examples to production.
import {gatewaysExamples} from './rc91-gateways-examples.mjs';

export function vsixExamples(){
 if(arguments.length)throw Error('Fixed IPv6 services only');
 const rows=[];
 for(const row of gatewaysExamples()){
  if(['network','broadcast'].includes(row.key))continue;
  const text=row.text.replaceAll('gw91_','vsix91_').replaceAll('2811','2911').replaceAll('2812','2912')
   .replace('192.0.2.91:','2001:db8:91::90.').replaceAll('192.0.2.0/','2001:db8:91::/')
   .replaceAll('192.0.2.','2001:db8:91::').replaceAll('198.51.100.129','2001:db8:92:0:8000::1')
   .replaceAll('198.51.100.','2001:db8:92::').replaceAll('198.18.0.','2001:db8:94::')
   .replaceAll('203.0.113.128/','2001:db8:93:0:8000::/').replaceAll('203.0.113.131','2001:db8:93:0:8000::11')
   .replaceAll('203.0.113.0/','2001:db8:93::/').replaceAll('203.0.113.','2001:db8:93::')
   .replaceAll('/24 ','/64 ').replaceAll('/25 ','/65 ');
  rows.push(Object.freeze({...row,text}));
  if(row.key!=='standard')continue;
  function add(key,label,from,to){
   if(!text.includes(from))throw Error('Missing IPv6 template field');
   rows.push(Object.freeze({id:row.group+'-'+key,group:row.group,key,label,text:text.replaceAll(from,to)}));
  }
  const net='2001:db8:93::/64',hop='gw 2001:db8:92::2',second=' }\nnet route /Common/vsix91_secondary { network ';
  add('host','Host route covers only member A',net,'2001:db8:93::11/128');
  add('override','Host route overrides the aggregate for B',hop,hop+second+'2001:db8:93:0:8000::11/128 gw 2001:db8:92::3');
  add('host-client','Host route for B uses the client VLAN',hop,hop+second+'2001:db8:93:0:8000::11/128 gw 2001:db8:91::2');
  add('expanded','Expanded IPv6 route spelling',net,'2001:0DB8:0093:0:0:0:0:0/64');
  add('tie-alias','Equivalent spelling of an existing prefix',hop,hop+second+'2001:0db8:0093:0:0:0:0:0/64 gw 2001:db8:92::3');
  add('self-alias','Expanded address of the server self IP',hop,'gw 2001:0DB8:92:0:0:0:0:1');
  add('subnet','Next hop has all interface bits clear',hop,'gw 2001:db8:92::');
  add('ipv4-gateway','IPv4 next hop for an IPv6 network',hop,'gw 198.51.100.2');
  add('ipv4-network','IPv4 network with an IPv6 gateway',net,'203.0.113.0/24');
  add('ipv4-source','IPv4 client range on an IPv6 listener','source 2001:db8:91::/64','source 192.0.2.0/24');
  add('ipv4-back','IPv4 self IP with an IPv6 next hop','2001:db8:92::1/64','198.51.100.1/24');
  add('prefix','IPv6 route prefix exceeds 128 bits',net,'2001:db8:93::/129');
  add('back-host','Single-address self IP excludes next hop','2001:db8:92::1/64','2001:db8:92::1/128');
  add('alternate','Same address on both nodes in different notation','2001:db8:93:0:8000::11','2001:0db8:93:0:0:0:0:11');
 }
 return Object.freeze(rows);
}
