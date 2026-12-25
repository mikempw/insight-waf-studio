// Positive comparison controls. Matching text here only identifies a
// candidate. The review must independently verify both profile receipts.
import {h2Examples} from './rc91-h2-examples.mjs';
import {h2extraExamples} from './rc91-h2extra-examples.mjs';
import {h2modeExamples} from './rc91-h2mode-examples.mjs';
import {h2routerExamples} from './rc91-h2router-examples.mjs';
import {fpcontrolExamples} from './rc91-fpcontrol-examples.mjs';
import {fastpathExamples} from './rc91-fastpath-examples.mjs';

const table=new Map();
function add(rows,original,alternative,reason){
 const lookup=id=>rows.find(row=>row.id===id)?.text;
 const from=lookup(original),to=lookup(alternative);
 if(!from||!to||from===to||table.has(from))throw Error('Incomplete traffic comparison');
 table.set(from,Object.freeze([reason,to]));
}
const h2=h2Examples(),router=h2routerExamples(),extra=h2extraExamples();
const selection='The appliance accepted this configuration. That does not confirm which server TLS profile handles a request. This example omits upstream SNI selection. Check certificate selection and backend routing with traffic.';
for(const side of ['terminating','bridge']){
 add(h2,side+'-sni',side+'-standard',selection);
 add(router,side+'-routerssl',side+'-routerstandard',selection);
}
for(const key of ['sni-both','sni-implicit'])
 add(extra,'bridge-'+key,'bridge-standard',selection+' It also limits HTTP/2 to the client side.');
const proxy='The appliance accepted these attachments. Full proxy behavior is uncertain with FastL4. Compare a standard TCP profile and retest connection handling.';
const datagram='The appliance accepted these attachments. The comparison switches from UDP to TCP. This changes the service protocol. Use it only if the client and server support TCP. Verify the original datagram service separately.';
add(h2modeExamples(),'clear-fast','clear-http',proxy);
add(extra,'bridge-udp','bridge-tcp',datagram);
add(extra,'bridge-udp-reuse','bridge-tcp-reuse',datagram);

const fastpath=fastpathExamples();
add(fastpath,'clear-fp-fasttcp-http','clear-fp-tcp-http',proxy);
for(const group of ['terminating','bridge','origin']){
 for(const kind of ['plain','http','reuse','shared','router'])
  add(fastpath,group+'-fp-udp-'+kind,group+'-fp-tcp-'+kind,datagram);
}

const controls=fpcontrolExamples();
add(controls,'clear-fast-cookie','clear-cookie',proxy);
for(const group of ['terminating','bridge']){
 for(const key of ['stock-udp','stock-reuse']){
  const reason=datagram+' The comparison adds HTTP.'+(key==='stock-reuse'?' It also removes OneConnect.':'');
  add(controls,group+'-'+key,group+'-stock',reason);
 }
}

export function transportReviewPair(text){
 return table.get(text)??null;
}
