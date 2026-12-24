import {filterExamples} from './rc91-filter-examples.mjs';
import {firewallExamples} from './rc91-firewall-examples.mjs';

// Never rewrite a customer's draft. The comparison layer also requires both
// recorded rejections and both exact positive controls for this attachment.
const rows=[...firewallExamples(),...filterExamples()];
const fixes=new Map([
 ['missing-policy',['standard','Point the listener at the declared firewall policy.']],
 ['https-missing-policy',['https','Point the HTTPS listener at the declared firewall policy and retain Client SSL.']],
 ['invalid-action',['standard','This example allows the specified client. Confirm the intended action before granting access.']],
 ['invalid-protocol',['standard','Use TCP to match this listener.']],
 ['noncanonical',['subnet','Clear the host bit and check that the /31 includes both intended clients.']],
 ['bad-address',['standard','Supply a valid source IP. The comparison uses the sample client.']],
 ['bad-prefix',['subnet','Use a valid prefix. Verify both addresses in the example /31 before granting access.']],
 ['invalid-port',['port','Match the HTTP listener on port 80. Check the destination service.']],
 ['missing-list',['list','Point the policy at the declared rule list.']],
 ['dual-missing',['dual-different','Point the staged attachment at the declared trial policy.']],
]);

export function firewallAlternative(text){
 const row=rows.find(r=>r.text===text);
 if(!row)return null;
 const [group,...parts]=row.id.split('-');
 const key=parts.join('-');
 let [next,advice]=fixes.get(key)??[];
 if(key==='decisive'||key==='decisive-words'){
  next='decisive-ly';
  advice='Use the single action accept-decisively. Confirm that a decisive action is intended.';
 }
 if(text.includes('security firewall address-list ')){
  const subnet=key.startsWith('nested-subnet')||key.startsWith('nested-bad-prefix');
  const nested=text.includes('security firewall rule-list ');
  next=subnet?'subnet':nested?'list':'standard';
  advice='This comparison uses a literal source '+(subnet?'subnet':'address')+' instead of a shared list. It will not follow list updates. '+
    (subnet?'The example uses an inline rule for the /31. Check both client addresses.':'Confirm which clients should have access.');
 }
 if(!next)return null;
 const fixed=rows.find(r=>r.id===group+'-'+next);
 return fixed?[advice,fixed.text]:null;
}
