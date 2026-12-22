import {createHash} from 'node:crypto';
import {firewallMatrix} from './rc30-firewall-services.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const rows=[];
// Keep the listener protocol's accept rule. Use a different protocol for
// the drop rule so reversing the declaration order never shadows it.
// Verify-merge does not establish runtime order or enforcement.
for(const base of firewallMatrix){
 if(base.module.endsWith('/missing-policy')||base.module.includes('/ipv6/')&&base.module.endsWith('/list'))continue;
 const [,family,protocol,mode,type]=base.module.split('/');
 const other=protocol==='tcp'?'udp':'tcp';
 const allow='qa_allow { action accept ip-protocol '+protocol+' }';
 const drop='qa_drop { action drop ip-protocol '+other+' }';
 for(const order of ['accept-first','drop-first']){
   const rules=order==='accept-first'?[allow,drop]:[drop,allow];
   const text=base.text.replace(allow,rules.join(' '));
   const module=['afm35',family,protocol,mode,type,order].join('/');
   const sha256=sha(text);
   if(text===base.text||!text.endsWith('\n')||text.includes("'")||rows.some(r=>r.sha256===sha256))throw Error(module);
   rows.push(Object.freeze({module,index:rows.length,text,sha256}));
 }
}
export const afm35=Object.freeze(rows);
export const afm35Pin=sha(JSON.stringify(afm35));
