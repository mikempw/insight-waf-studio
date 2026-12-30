// One fixed rehearsal, separate from the editable single UDP listener.
// This browser module never authorizes a live submission or consumes a
// command, identity, inventory or receipt supplied by the draft.
const commands=Object.freeze([
 'create net vlan /Common/qa_client interfaces add { 1.1 { untagged } }',
 'create net self /Common/qa_front address 198.18.77.1/29 vlan /Common/qa_client allow-service none',
 'create gtm pool a /Common/qa_dnspool load-balancing-mode fallback-ip fallback-ip 198.18.77.3',
 'create gtm wideip a /Common/qa.example.invalid pools add { /Common/qa_dnspool { order 0 } }',
 'create gtm listener /Common/qa_dns_udp address 198.18.77.6 port 53 ip-protocol udp profiles add { /Common/dns { } /Common/udp { } } vlans add { /Common/qa_client } vlans-enabled',
 'create gtm listener /Common/qa_dns_tcp address 198.18.77.6 port 53 ip-protocol tcp profiles add { /Common/dns { } /Common/tcp { } } vlans add { /Common/qa_client } vlans-enabled'
]);
const inverse=Object.freeze([
 'delete gtm listener /Common/qa_dns_tcp',
 'delete gtm listener /Common/qa_dns_udp',
 'delete gtm wideip a /Common/qa.example.invalid',
 'delete gtm pool a /Common/qa_dnspool',
 'delete net self /Common/qa_front',
 'delete net vlan /Common/qa_client'
]);
export const listener107=Object.freeze({
 family:'listener',id:'studio-listener107',commands,change:commands.join('\n'),undo:inverse.join('\n')
});

// Count confirmed pairs, never individual commands or an ambiguous submit.
// Stop at any complete stage and rehearse restoring only that prefix.
const stages=['Network','DNS records','UDP and TCP listeners'];
// Require the lab service path as well as the direct configuration links.
// A listener may be syntactically valid without the example A record.
const listenerNeeds=[[0,'vlans add { '],[1],[3]];
const needs=[[],[[0,'vlan ']],[],[[2,'pools add { ']],listenerNeeds,listenerNeeds];
export function listener107Review(completed){
 if(arguments.length!==1||!Number.isInteger(completed)||completed<1||completed>3)
  throw Error('Choose a completed lab stage.');
 const active=[],steps=[],undo=[];
 for(let n=0;n<completed;n++){
  const pair=commands.slice(2*n,2*n+2);
  for(const line of pair){
   const key=/^create ((?:net (?:vlan|self)|gtm (?:pool a|wideip a|listener)) \/Common\/[a-z0-9_.]+) /.exec(line)?.[1];
   if(!key||active.includes(key))throw Error('Check lab object identity.');
   for(const [prior,prefix] of needs[active.length]){
    if(!active[prior]||prefix&&!line.includes(prefix+active[prior].split(' ').at(-1)+' '))
     throw Error('Check lab dependencies.');
   }
   active.push(key);
  }
  steps.push(stages[n]);
 }
 const objects=active.slice();
 for(const line of inverse.slice(6-2*completed)){
  if(line!=='delete '+active.pop())throw Error('Check lab recovery order.');
  undo.push(line);
 }
 return {status:'MODEL_ONLY',stages:steps,objects,change:commands.slice(0,2*completed).join('\n'),undo:undo.join('\n'),
  rollbackVerified:false,deploymentEnabled:false};
}

export function listener107Panel({el,btn}){
 const panel=el('details');
 panel.className='planVerify';
 const result=el('div');
 result.setAttribute('aria-live','polite');
 const show=completed=>{
  const plan=listener107Review(completed);
  result.replaceChildren(
   el('h4','After stage '+completed+' of 3'),el('p',plan.stages.join(' → ')),
   el('p',completed===3?
    'Expected DNS answer for qa.example.invalid over UDP and TCP on 198.18.77.6 port 53 is 198.18.77.3. No application traffic is modeled.':
    'The listeners do not exist at this point. Expect no DNS answer.'),
   el('strong','Proposed commands in pairs'),el('pre',plan.change),
   el('strong','Modeled rollback for these completed pairs'),el('pre',plan.undo),
   el('p','After rollback, expect no DNS answer. Confirm the running state and the original bigip_gtm.conf file after GTM autosave. If a commit is uncertain, inspect the actual state before attempting recovery.'));
 };
 panel.append(el('summary','Rehearse a separate UDP and TCP DNS service offline'),
  el('p','Your editable draft creates one UDP listener on an existing VLAN. This lab example creates six objects in three transactions and leaves your draft unchanged.'),
  el('p','Assumes an isolated standalone VE on 17.5.1.6 build 0.0.25 with only GTM and LTM nominal, interface 1.1 available, and no existing VLANs, self IPs, A pools, A wide IPs or DNS listeners.'),
  el('p','Offline model only. No device check, verified rollback or deployment is available here.'),
  el('p','The VLAN carries the self IP and both listeners. The wide IP selects the fallback pool. Remove both listeners before removing the DNS records or network.'),
  el('strong','Choose the last completed stage to review recovery.'));
 for(const [i,name] of stages.entries())panel.append(btn((i+1)+'. '+name,()=>show(i+1)));
 show(3);
 panel.append(result);
 return panel;
}
