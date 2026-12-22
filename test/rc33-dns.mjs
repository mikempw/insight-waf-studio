// Configuration-only. Static fallback addresses point to distinct LTM VIPs.
// Selection order and monitor associations do not prove live site failover.
import {createHash} from 'node:crypto';
import {combined} from './rc30-combined-services.mjs';
import {dnsMatrix} from './rc30-dns-services.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const cases=[];
for(const type of ['a','aaaa'])for(const service of ['tcp','https']){
 const template=combined.find(c=>c.module==='combined/'+type+'/custom/both/'+service).text.trimEnd().split('\n');
 const sites=['east','west'];
 const vip=site=>(type==='a'?'198.51.100.':'2001:db8:10::')+(site==='east'?'90':'91');
 const endpoint=site=>template.slice(2,5).map(line=>line
   .replaceAll(vip('east'),vip(site))
   .replaceAll(type==='a'?'192.0.2.81':'2001:db8:11::81',(type==='a'?'192.0.2.':'2001:db8:11::')+(site==='east'?'81':'82'))
   .replaceAll('/Common/qa_', '/Common/qa_'+site+'_'));
 const pools=sites.map(site=>'gtm pool '+type+' /Common/qa_'+site+' { ttl 30 load-balancing-mode fallback-ip fallback-ip '+vip(site)+' }');
 for(const mode of ['global-availability','round-robin','ratio'])for(const first of sites){
   const wide=dnsMatrix.find(c=>c.module==='gtm/'+type+'/'+mode+'/30').text.trimEnd().split('\n').at(-1);
   const ordered=first==='east'?wide:wide.replace('qa_east','qa_tmp').replace('qa_west','qa_east').replace('qa_tmp','qa_west');
   const module=['dns-failover',type,service,mode,first].join('/');
   const text=[...pools,ordered,...sites.flatMap(endpoint),...template.slice(5)].join('\n')+'\n';
   const sha256=hash(text);
   if(text.includes("'")||cases.some(c=>c.sha256===sha256))throw Error(module);
   cases.push(Object.freeze({module,index:cases.length,text,sha256}));
 }
}
export const dns=Object.freeze(cases);
export const dnsPin=hash(JSON.stringify(dns));
