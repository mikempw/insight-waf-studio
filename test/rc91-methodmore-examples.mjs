// Holdout cohort. Change service names, clients' target, backend addresses,
// ports, request values and operators independently of the original fixtures.
import {methodsExamples} from '../public/rc91-methods-examples.mjs';
import {methodguardExamples} from '../public/rc91-methodguard-examples.mjs';
export function methodmoreExamples(){
 const rows=[];
 for(const group of ['http','https','waf','secure']){
  const tls=['https','secure'].includes(group),waf=['waf','secure'].includes(group);
  const set=waf?methodguardExamples():methodsExamples();
  for(const [key,verb,shape] of [
   ['patch','PATCH','post'],['put','PUT','request'],['head','HEAD','implicit'],
   ['options','OPTIONS','both'],['remove','DELETE','path'],['extension','REPORT','host'],
   ['choices','DELETE OPTIONS','post'],['wrong','HEAD','bad-operator'],
   ['absent','PUT','missing-pool'],['unparsed','PATCH','no-http']
  ]){
   const {text}=set.find(r=>r.id===group+(waf?'-guard-':'-')+shape);
   const service=text.replaceAll('method91_','method91_other_')
    .replaceAll('192.0.2.9','192.0.2.6').replaceAll(':8080',':8181')
    .replace('198.51.100.99:'+(tls?443:80),'198.51.100.89:'+(tls?8443:8081))
    .replace('shop.example.invalid','checkout.example.invalid')
    .replace('values { /shop }','values { /orders }')
    .replace('values { POST }','values { '+verb+' }');
   rows.push(Object.freeze({id:group+'-'+key,text:service}));
  }
 }
 return Object.freeze(rows);
}
