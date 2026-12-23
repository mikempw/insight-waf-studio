import {createHash} from 'node:crypto';
// Test-only, fixed external resolution for the isolated VIP. No deployment adapter.
export const dnsStages=Object.freeze([
 'create gtm pool a /Common/qa_dnspool load-balancing-mode fallback-ip fallback-ip 198.18.77.3',
 'create gtm wideip a /Common/qa.example.invalid pools add { /Common/qa_dnspool { order 0 } }',
 ...['udp','tcp'].map(p=>'create gtm listener /Common/qa_dns_'+p+' address 198.18.77.6 port 53 ip-protocol '+p+' profiles add { /Common/dns { } /Common/'+p+' { } } vlans add { /Common/qa_client } vlans-enabled')
]);
export const dnsUndo=Object.freeze([
 'delete gtm listener /Common/qa_dns_tcp',
 'delete gtm listener /Common/qa_dns_udp',
 'delete gtm wideip a /Common/qa.example.invalid',
 'delete gtm pool a /Common/qa_dnspool'
]);

// Only append to an already verified service. Remove listeners before the
// network and the Wide IP before its pool, even after a partial creation.
export function appendDns(base,stages=dnsStages,undo=dnsUndo){
 const pin=createHash('sha256').update(JSON.stringify([stages,undo])).digest('hex');
 if(pin!=='ba82b4d50931ab87955533f4d4ebefa86b0011dcff7edf5715add64ac76109d4'||base.length<2||base[0].length)throw Error('Unreviewed fixture');
 const table=base.slice();
 const created=[];
 for(const cmd of stages){
   const key=cmd.split(' ').slice(1,cmd.startsWith('create gtm listener ')?4:5).join(' ');
   created.unshift('delete '+key);
   const expected=undo.slice(-created.length);
   if(created.join('\n')!==expected.join('\n'))throw Error('Unsafe inverse');
   table.push([...expected,...base.at(-1)]);
 }
 return table;
}
