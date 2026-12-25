// Exact comparisons only. The view separately checks the paired appliance
// results for both inputs before presenting the alternative.
import {dnswafExamples} from './rc91-dnswaf-examples.mjs';

const advice={
 'missing-dc':'Restore the data center referenced by the GTM server.',
 'missing-monitor':'Restore the TCP monitor used by the GTM virtual service.',
 'missing-server':'Restore the server that provides the GTM pool member.',
 'missing-virtual':'Declare the virtual service named by the GTM pool member.',
 'wrong-member':'Point the GTM pool member to a virtual service on the named server.',
 'missing-pool':'Restore the GTM pool referenced by the Wide IP.',
 'query-missing':'Restore the DNS profile referenced by the query listeners.',
 'query-parent':'Inherit the DNS profile from the existing /Common/dns parent.',
 'query-tcp-udp':'Use TCP on the TCP query listener and retain the DNS profile.',
 'query-udp-tcp':'Use UDP on the UDP query listener and retain the DNS profile.',
 'query-duplicate':'Remove the duplicate TCP listener and retain one listener per transport.',
 'no-fallback':'Include an unconditional ASM action for requests outside the matching rule.',
 'no-websecurity':'Attach websecurity to the web listener with the ASM policy.',
 'no-http':'Attach an HTTP profile to satisfy the HTTP policy requirements.',
 'route-pool':'Use the declared shop pool in the forwarding action.',
 'missing-guard':'Point the ASM action at the declared WAF policy.',
 'missing-front':'Attach the declared LTM policy to the virtual server.',
 'bad-tls':'Set the client SSL profile context to clientside.',
 'wrong-transport':'Use a TCP profile on the TCP web listener.'
};
const examples=dnswafExamples();
const pairs=new Map();
for(const {group,key,text} of examples){
 if(!Object.hasOwn(advice,key))continue;
 const standard=examples.find(e=>e.group===group&&e.key==='standard');
 pairs.set(text,Object.freeze([text,standard.text,advice[key]]));
}
export function dnswafPair(text){
 return pairs.get(text)??null;
}
