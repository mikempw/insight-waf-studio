import {edgeExamples} from './rc91-edge-examples.mjs';

// Synthetic RFC 1918 subnets. The node, client, DNS and HTTPS networks are
// distinct. Nothing here is read from a controller or customer inventory.
export function privateExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 const rows=[];
 for(const item of edgeExamples()){
  const key=item.id.slice(item.group.length+1);
  if(!['standard','order','broader','dns-only','no-filter','no-guard','no-service','no-origin','no-dns-profile','udp-tcp','no-tls','service-port'].includes(key))continue;
  const text=item.text.replaceAll('edge91','orders91')
   .replaceAll('192.0.2.111','172.29.71.51').replaceAll('192.0.2.8','10.71.6.8')
   .replaceAll('203.0.113.53','192.168.71.53').replaceAll('198.51.100.11','10.71.22.11');
  const group='private-'+item.group;
  const add=(key,label,text)=>rows.push(Object.freeze({id:group+'-'+key,group,label,text,
   repair:key==='standard'?null:group+'-standard'}));
  add(key,item.label,text);
  if(key==='standard'){
   for(const [suffix,label,cidr] of [
    ['host','Use a single private host prefix','10.71.6.8/32'],
    ['network','Allow the private client subnet','10.71.6.0/24'],
    ['unaligned','Set host bits under a subnet mask','10.71.6.8/24'],
    ['invalid','Give the client an impossible prefix length','10.71.6.8/33'],
    ['any','Allow every IPv4 source','0.0.0.0/0']
   ])add(suffix,label,text.replaceAll('10.71.6.8 }',cidr+' }'));
  }
 }
 return Object.freeze(rows);
}
