import {prepareFull,selectCases} from './ve-corpus.mjs';
import {familyVariation} from '../public/rc91-pair-builder.mjs';
import {bindingsExamples} from '../public/rc91-bindings-examples.mjs';

export async function componentMappings(){
 await prepareFull();
 const result=[],cache=new Map();
 function add(part,index,target,advice){
  if(!cache.has(part))cache.set(part,selectCases('rc88-full-asm-'+part));
  const rows=cache.get(part);
  result.push({part,index,change:rows[index].text,text:rows[target].text,advice});
 }
 // Each constraint alters one property of its own preceding reference.
 for(const i of [1,3,5])add('constraints',i,i-1,'Use the distinct VLAN name edge91_vlan and confirm its tag and partition.');
 for(const i of [7,9,11])add('constraints',i,i-1,'Use TCP for this HTTPS service. Check that the application expects TCP before changing transport.');
 for(const [i,j,why] of [
  [12,10,'Bind the declared VLAN. Check which clients should reach this virtual server.'],
  [13,10,'Link the Wide IP to the declared DNS pool. Verify pool members and fallback behavior.'],
  [14,10,'Restore the built-in Server SSL parent. Review the inherited server-side TLS settings.'],
  [15,10,'Attach the declared LTM policy. Test that it selects the intended WAF policy.'],
  [17,16,'Use the built-in analytics profile as the parent and verify AVR availability.'],
  [20,18,'The upper port 65536 exceeds 65535. The example reserves ports 4000 through 5000.'],
  [22,21,'Use a nonnegative rule precedence. Check that precedence 10 gives the intended rule order.'],
  [23,21,'Set an explicit gate status. This example enables the gate. Confirm that this is intended.'],
  [25,24,'The example omits the missing application service. Restore its definition if ownership is required.'],
  [27,26,'The example omits the missing application service. Restore its definition if ownership is required.'],
  [29,28,'Choose an existing application template. This example uses none and cannot test the missing template.'],
  [31,30,'The example uses default HTTP_REQUEST priority. Check execution order with all attached iRules.'],
  [32,30,'Use a supported iRule event. Confirm that HTTP_REQUEST matches the intended trigger.'],
  [36,35,'Select a supported blocking mode. This example enables blocking. Test WAF enforcement separately.']
 ])add('constraints',i,j,why);
 const components={1:1085,11:1109,19:1089,21:1087,25:1094,33:1120};
 for(const [i,id] of Object.entries(components)){
  const {guidance}=familyVariation(id);
  add('state',Number(i),Number(i)-1,guidance.replace('standard pair','standard example'));
 }
 for(const i of [23,27,29,31])add('state',i,i-1,'This example removes the extra Client SSL profile. If TLS is required, restore its missing parent before use.');
 add('state',35,34,'Match the node address to its pool member. Confirm that the selected address serves HTTPS.');
 add('state',38,36,'Remove the unknown NTP property. Replace the example time server with your approved server and retain the previous list.');
 add('state',41,39,'Select a valid schedule status. The example disables downloads. Confirm the intended schedule and preserve the original state.');
 add('state',44,42,'Use a valid TCP port for the analytics destination. Confirm that the collector listens on port 514 and retain the original export settings.');
 // Match the purpose of the declaration even when the original example
 // paired it with an unrelated module feature or an unrestricted source.
 const classic=selectCases('rc88-full-asm-5');
 for(const [index,text,advice] of [
  [7,selectCases('rc88-full-asm-aclmerge')[3].text,'The rule references an undefined source list. The separate qa_rules example limits TCP to one documentation address. Verify the actual list and never drop the source restriction.'],
  [9,classic[92].text,'Define the missing A pool and reference it from the Wide IP. The example pool is empty. Add and test the required DNS members before use.'],
  [17,classic[154].text,'Reference a declared iRule. The example renames the listener, adds TCP and HTTP and uses a return-only rule. Verify the intended rule, TLS and backend routing separately.']
 ])result.push({part:'state',index,change:selectCases('rc88-full-asm-state')[index].text,text,advice});
 const bindings=bindingsExamples();
 for(const index of [1,5,8,12,14,15,17,21,23,27,29,33]){
  const r=bindings[index],j=bindings.findIndex(b=>b.id===r.repair);
  add('bindings',index,j,'Reference the declared firewall policy on every affected listener. Check the web, DNS TCP and DNS UDP paths independently.'+
   (r.group==='staged'?' This example keeps staging enabled and cannot establish enforcement.':''));
 }
 add('aclmerge',6,5,'Reference the declared firewall rule list. Confirm the TCP source restriction before attachment.');
 for(const i of [8,13])add('aclmerge',i,i-1,'Declare the referenced firewall policy. The example permits TCP from one documentation address. Verify the intended sources and rule order.'+(i===13?' Staged rules do not establish enforcement.':''));
 return result;
}
