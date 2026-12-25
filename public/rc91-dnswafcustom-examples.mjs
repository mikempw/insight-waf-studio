// Additional paired controls with a different service, hostname, path,
// backend ports and query address. No production device data.
import {dnswafExamples} from './rc91-dnswaf-examples.mjs';

const selected=new Set(['standard','mismatch-port','different-host','missing-dc',
 'query-tcp-udp','no-fallback','route-pool','transparent']);
export function dnswafcustomExamples(){
 if(arguments.length)throw Error('Fixed services only');
 return Object.freeze(dnswafExamples().filter(r=>selected.has(r.key)).map(r=>Object.freeze({
  ...r,id:'orders-'+r.id,
  text:r.text.replaceAll('waf91_','shop92_').replaceAll('site91_','zone92_')
   .replaceAll('shop.example.invalid','orders.example.invalid')
   .replaceAll('other.example.invalid','away.example.invalid').replaceAll('values { /shop }','values { /catalog }')
   .replaceAll('192.0.2.71','192.0.2.151').replaceAll('192.0.2.72','192.0.2.152')
   .replaceAll('198.51.100.97','198.51.100.151').replaceAll('198.51.100.112','198.51.100.152')
   .replaceAll('203.0.113.53','203.0.113.153')
   .replaceAll(':8443',':7443').replaceAll(':443',':8443').replaceAll(':8080',':9443')
 })));
}
