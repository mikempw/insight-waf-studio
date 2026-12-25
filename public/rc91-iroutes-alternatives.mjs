// The editor checks both recordings for each side before displaying a pair.
// The advice describes the particular example. No substitution into user Tcl.
import {iroutesExamples} from './rc91-iroutes-examples.mjs';

const fixes={
 'client-http':'Use the standard HTTP profile on both sides of this TCP listener.',
 'server-http':'Use the standard HTTP profile on both sides of this TCP listener.',
 'no-http':'Attach HTTP to provide the HTTP_REQUEST event.',
 'tls-no-http':'Keep client SSL and add HTTP parsing for HTTP_REQUEST.',
 'bad-tls':'Set the client SSL profile to clientside. Check the certificate separately.',
 udp:'The event requires HTTP. The alternative changes UDP to TCP with HTTP. If clients require UDP, redesign the rule for that transport.',
 'udp-http':'The alternative changes UDP to TCP with HTTP. Confirm the intended client transport before using it.',
 'wrong-transport':'Attach TCP to match the declared protocol.',
 fast:'The alternative uses a standard TCP and HTTP listener for HTTP_REQUEST. Check the effect of leaving FastL4.',
 'missing-default':'Use the existing main pool as the default pool.',
 'missing-pool':'Point the rule to the declared shop pool.',
 'missing-rule':'Attach the declared rule name.',
 'detached-pool':'Correct the pool name inside the rule even while it is detached. The alternative keeps it detached.',
 member:'Use the same address for the shop member and its declared node.',
 monitor:'Use the existing HTTP monitor for the shop pool and check its health criteria.'
};
const rows=iroutesExamples();
const pairs=new Map();
for(const {group,key,text} of rows){
 if(!Object.hasOwn(fixes,key)||group==='client'&&['no-http','tls-no-http','udp','fast'].includes(key))continue;
 const alternative=key==='detached-pool'?'detached':['bad-tls','tls-no-http'].includes(key)?'https':'standard';
 const replacement=rows.find(r=>r.group===group&&r.key===alternative);
 pairs.set(text,Object.freeze([text,replacement.text,fixes[key]]));
}
export function iroutesPair(text){
 return pairs.get(text)??null;
}
