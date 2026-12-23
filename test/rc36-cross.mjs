import {createHash} from 'node:crypto';
import {asm34} from './rc34-asm.mjs';
import {afm35} from './rc35-afm.mjs';
import {combined} from './rc30-combined-services.mjs';

// A GTM static fallback points to one protected HTTPS VIP. No live DNS,
// failover, AFM order, or WAF enforcement is implied by a verify-merge.
const sha=text=>createHash('sha256').update(text).digest('hex');
const rows=[];
const dns=combined.find(c=>c.module==='combined/a/custom/both/https').text.trimEnd().split('\n');
for(const blocking of ['enabled','disabled'])for(const logging of ['quiet','log']){
 const service=asm34.find(c=>c.module===['asm34',blocking,'https',logging,'cookie'].join('/')).text;
 const vip=service.match(/destination \/Common\/([\d.]+):443 /)[1];
 for(const mode of ['enforced','staged'])for(const type of ['inline','list']){
   const afm=afm35.find(c=>c.module===['afm35','ipv4','tcp',mode,type,'accept-first'].join('/')).text;
   const firewall=afm.split('\n').filter(line=>line.startsWith('security firewall '))
     .map(line=>line.replace('/Common/qa_guard ','/Common/qa_edge '));
   const protectedService=service.replace('ip-protocol tcp ', 'ip-protocol tcp fw-'+mode+'-policy /Common/qa_edge ');
   const pool='gtm pool a /Common/qa_dnspool { ttl 30 load-balancing-mode fallback-ip fallback-ip '+vip+' }';
   const text=[pool,dns[1],...dns.slice(5),...firewall,protectedService].join('\n');
   const module=['cross',blocking,logging,mode,type].join('/');
   const sha256=sha(text);
   if(!text.endsWith('\n')||text.includes("'")||rows.some(r=>r.sha256===sha256))throw Error(module);
   rows.push(Object.freeze({module,index:rows.length,text,sha256}));
 }
}
export const cross=Object.freeze(rows);
export const crossPin=sha(JSON.stringify(cross));
