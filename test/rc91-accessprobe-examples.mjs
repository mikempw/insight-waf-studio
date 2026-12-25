// Frozen second sample. All inputs use reserved example ranges and
// carry no credentials. Keep the original proposals separately.
import {accessExamples} from '../public/rc91-access-examples.mjs';
import {accessfixExamples} from '../public/rc91-accessfix-examples.mjs';

export function accessprobeExamples(){
 if(arguments.length)throw Error('Fixed examples only');
 const all=[...accessExamples(),...accessfixExamples()],rows=[];
 for(const group of ['access','hook','waf']){
  const get=id=>all.find(r=>r.id===group+'-'+id).text;
  const classic=get('fix-classic');
  function add(key,text){
   const id=group+'-probe-'+key;
   const change=text.replaceAll(/path91_(?!access|rule)/g,'shop91_')
    .replaceAll('192.0.2.181','192.0.2.193')
    .replaceAll('198.51.100.181:443','203.0.113.206:9443')
    .replaceAll('shop91_node:8443','shop91_node:443');
   rows.push(Object.freeze({id,text:change}));
  }
  add('standard',classic);
  add('modern',get('standard'));
  add('complete',get('fix-full'));
  add('localized',get('fix-classic-localized'));
  add('default',get('fix-default'));
  add('alternative',classic.replace('198.51.100.181:443','198.51.100.199:8443').replace('path91_node:8443','path91_node:9443'));
  for(const key of ['late-access','late-agent','late-deny','late-policy','wrong-agent','wrong-deny','missing-deny','omit-deny','wrong-start','wrong-ending','missing-pool','missing-access','wrong-log','no-log'])
   add(key,get(key).replace('source modern','source standard'));
 }
 return Object.freeze(rows);
}
