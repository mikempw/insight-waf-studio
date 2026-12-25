// Whole, fixed IPv6 examples only. The editor also requires a matching
// rejection and a separate acceptance from each modeled VE profile.
import {vsixExamples} from './rc91-vsix-examples.mjs';

const corrections={
 'tie-alias':'The two prefixes use different spellings of the same network. Compare a single route to the intended gateway.',
 'self-alias':'The expanded IPv6 next hop is the BIG-IP self IP. Choose a distinct, reachable router on the server network.',
 'ipv4-gateway':'Use an IPv6 next hop on the directly connected server subnet. Confirm whether cross-family routing was intended.',
 'ipv4-network':'The alternative changes the backend prefix to the members’ IPv6 subnet. Verify the address family and routing design.',
 'ipv4-source':'Use a client source range in the listener’s IPv6 family. Confirm which clients should match.',
 'ipv4-back':'Use a server-side IPv6 self IP on the same network as the next hop. Confirm address ownership separately.',
 'prefix':'The prefix exceeds 128 bits. Compare the /64 matching both backend addresses.',
 'back-host':'A /128 identifies just the self IP. Use a subnet that also covers the intended gateway.',
 'alternate':'Use distinct backend IPv6 addresses. Expanded and compressed spellings can refer to the same node.',
 'tie':'Keep a single gateway for the backend prefix. Confirm which router should be preferred.',
 'self':'Choose a router address different from the server self IP.',
 'outside':'Use an IPv6 gateway on the directly connected server subnet.',
 'recursive':'Use a directly attached router outside the remote destination network.',
 'host-bits':'Use an aligned network prefix. The alternative covers both members with 2001:db8:93::/64.',
 'direct-route':'Check the intended backend prefix. The alternative replaces the route overlapping the directly connected client network.',
 'back-missing':'Restore the server self IP and its VLAN so the gateway can be resolved.',
 'back-mask':'Check the server self IP and prefix length. The alternative uses a /64 containing the gateway.',
 'back-vlan':'Reference the inside VLAN declared in this configuration from the server self IP.',
 'vlan-missing':'Restore the inside VLAN before attaching the server self IP.',
 'tag':'Give the VLANs distinct tags. Confirm the actual network design before selecting tags.',
 'vip-vlan':'Reference the declared outside VLAN from the virtual server.',
 'source':'Use an aligned IPv6 client prefix. Confirm which clients should reach the listener.',
 'snat':'The alternative uses Automap. Configure an explicit translation pool if a specific source address is required.',
 'wrong-transport':'Match the TCP listener with a TCP transport profile.',
 'pool':'Point the listener at the declared origin pool.',
 'monitor':'Use the declared HTTP monitor and check that the backend serves the expected response.',
 'duplicate':'Use distinct backend IPv6 addresses. Confirm each address identifies the intended server.'
};
const rows=vsixExamples();
const pairs=new Map();
for(const {group,key,text} of rows){
 if(!Object.hasOwn(corrections,key))continue;
 const standard=rows.find(row=>row.group===group&&row.key==='standard');
 pairs.set(text,Object.freeze([text,standard.text,corrections[key]]));
}
export function vsixPair(text){
 return pairs.get(text)??null;
}
