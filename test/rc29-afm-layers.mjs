// Fixed declarations for the isolated lab only. No transport.
import {dual,dualUndo} from './rc29-network.mjs';
import {dnsStages,dnsUndo} from './rc29-dns-lab.mjs';
import {stages as asm,rollback as undoAsm} from './rc29-asm-lab.mjs';

const source='source { address-lists add { /Common/qa_blocked } }';
const ports='destination { port-lists add { /Common/qa_services } }';
const rules=['icmp','tcp','udp'].map((p,i,order)=>'qa_'+p+' { place-after '+(i?'qa_'+order[i-1]:'last')+' action drop ip-protocol '+p+' '+source+(p==='icmp'?'':' '+ports)+' }');
export const firewall=[
 'create security firewall address-list /Common/qa_blocked addresses add { 198.18.77.5 }',
 'create security firewall port-list /Common/qa_services ports add { 53 80 }',
 'create security firewall rule-list /Common/qa_filter rules add { '+rules.join(' ')+' }',
 'create security firewall policy /Common/qa_guard rules add { qa_filter { place-after last rule-list /Common/qa_filter } }'
];
export const attach='modify net route-domain /Common/0 fw-enforced-policy /Common/qa_guard';
export const detach='modify net route-domain /Common/0 fw-enforced-policy none';
const undoFw=firewall.map(c=>c.split(' ').slice(0,5).join(' ').replace('create','delete')).reverse();
export function layer(step){
 if(![1,2,3,4].includes(step))throw Error('Unknown AFM phase');
 const service=step===1?[dual[0],dual[2]]:step===4?asm:dual;
 const undo=step===1?[dualUndo[5],dualUndo[6]]:step===4?undoAsm:dualUndo;
 return {create:[...service,...(step>=3?dnsStages:[]),...firewall],
   remove:[...undoFw,...(step>=3?dnsUndo:[]),...undo]};
}
