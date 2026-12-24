// A suggestion is usable as a separate exercise only after exact input,
// paired evidence, and strict replay checks. Never edit the original.
import {generateServiceFix,serviceFixes} from './rc88-service-fixes.mjs';

const serviceExamples=serviceFixes.map(({index})=>generateServiceFix(index));
export function adjustedExample(text){
 const prefix=/\/Common\/(vx|shopwest)_/.exec(text)?.[1];
 if(prefix){
  const rename=s=>s.replaceAll('/Common/qa_','/Common/'+prefix+'_');
  for(const service of serviceExamples)if(rename(service.original)===text)
   return {change:rename(service.corrected),reason:service.reason};
 }
 const edits=[
  [' /Common/dns { }',':443 ',':53 ','Use the standard DNS port only for an ordinary DNS service. Check UDP and TCP queries against the selected listener.'],
  ['ip-protocol udp profiles { /Common/udp { } /Common/clientssl','ip-protocol udp profiles { /Common/udp','ip-protocol tcp profiles { /Common/tcp','Switch to TCP only for a stream TLS service. Confirm the TLS handshake. A datagram service needs a separate DTLS design.'],
  ['ltm lsn-pool ','5000-4000','4000-5000','Use an ascending translation range. Verify available ports and translated connections.'],
  ['ltm profile client-ssl ','cert /Common/edge91_absent.crt ','','This example inherits the parent certificate. Check the certificate, key binding and hostname before use.'],
  ['asm policy ','encoding nosuchcharset','encoding utf-8','Choose an encoding that matches the application. Check inspection using valid and invalid requests.']
 ];
 for(const [marker,from,to,reason] of edits)
  if(text.includes(marker)&&text.split(from).length===2)return {change:text.replace(from,to),reason};
 return null;
}
