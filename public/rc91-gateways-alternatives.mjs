// Only compare exact rejected inputs. Both profiles must independently
// confirm the rejection and the proposed alternative in the editor.
import {gatewaysExamples} from './rc91-gateways-examples.mjs';

const corrections={
 tie:'Keep a single gateway for the backend prefix. Confirm which router should be preferred.',
 self:'Choose a distinct router on the server subnet. The BIG-IP self IP is not its own next hop.',
 outside:'Use a gateway on the directly connected server subnet.',
 recursive:'Replace the gateway inside the remote prefix with a directly connected router.',
 'host-bits':'Use the aligned network 203.0.113.0/24 for this route.',
 'direct-route':'Use the remote backend prefix instead of the directly connected client network.',
 'back-missing':'Declare the server self IP and its VLAN so the gateway can be resolved.',
 'back-mask':'Check the server self IP and mask. The alternative uses a /24 containing the gateway.',
 'back-vlan':'Point the server self IP to the declared inside VLAN.',
 'vlan-missing':'Declare the inside VLAN before the server self IP.',
 tag:'Use distinct client and server VLAN tags. Check the network design before changing a tag.',
 'vip-vlan':'Use the declared client VLAN on the virtual server.',
 source:'Use the aligned client subnet. Confirm the complete set of allowed clients.',
 snat:'The comparison uses Automap. If a specific translation address is required, configure a SNAT pool instead.',
 'wrong-transport':'Attach a TCP profile to the TCP listener.',
 pool:'Use the declared origin pool on the virtual server.',
 monitor:'Use the HTTP monitor and confirm its request and response criteria.',
 duplicate:'Assign a different address to the second node. Verify that it identifies the intended backend.'
};
const examples=gatewaysExamples();
const pairs=new Map();
for(const row of examples){
 if(!Object.hasOwn(corrections,row.key))continue;
 const replacement=examples.find(r=>r.group===row.group&&r.key==='standard');
 pairs.set(row.text,Object.freeze([row.text,replacement.text,corrections[row.key]]));
}
export function gatewaysPair(text){
 return pairs.get(text)??null;
}
