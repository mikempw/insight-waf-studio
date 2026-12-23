// Synthetic listener-specific AFM declarations. Never install the merge files.
import {createHash} from 'node:crypto';
const sha=text=>createHash('sha256').update(text).digest('hex');
export const firewallMatrix=[];
export const controls=[];
function add(module,lines){
 const text=lines.join('\n')+'\n';
 const index=firewallMatrix.length,sha256=sha(text);
 if(text.includes("'")||firewallMatrix.some(c=>c.module===module||c.sha256===sha256))throw Error(module);
 firewallMatrix.push(Object.freeze({module,index,text,sha256}));
 return index;
}
for(const family of ['ipv4','ipv6']){
 const v6=family==='ipv6';
 const vip=v6?'2001:db8:1::24.8443':'198.51.100.24:8443';
 const source=v6?'2001:db8:3::/64':'203.0.113.0/24';
 const origin=v6?'2001:db8:2::4':'192.0.2.4';
 for(const protocol of ['tcp','udp'])for(const mode of ['enforced','staged'])for(const type of ['inline','list']){
   const label=['firewall',family,protocol,mode,type].join('/');
   const rule='qa_allow { action accept ip-protocol '+protocol+' }';
   const lines=[
     'ltm node /Common/qa_node { address '+origin+' }',
     'ltm pool /Common/qa_pool { members { /Common/qa_node:8443 { address '+origin+' } } }',
     ...(type==='list'?['security firewall rule-list /Common/qa_filter { rules { '+rule+' } }']:[]),
     'security firewall policy /Common/qa_guard { rules { '+(type==='list'?'qa_group { rule-list /Common/qa_filter }':rule)+' } }',
     'ltm virtual /Common/qa_front { destination /Common/'+vip+' source '+source+' ip-protocol '+protocol+' pool /Common/qa_pool profiles { /Common/'+protocol+' { } } fw-'+mode+'-policy /Common/qa_guard }'
   ];
   const good=add(label,lines);
   if(type==='inline'){
     const bad=add(label+'/missing-policy',lines.with(-1,lines.at(-1).replace('/Common/qa_guard','/Common/qa_absent')));
     controls.push({bad,good,reason:'Reference the declared AFM policy on the '+mode+' listener attachment.'});
   }
 }
}
Object.freeze(firewallMatrix);
Object.freeze(controls);
export const firewallMatrixPin=sha(JSON.stringify(firewallMatrix));
