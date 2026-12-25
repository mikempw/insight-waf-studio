// Independent variations of the exact listener. Keep the client address,
// listener, WAF dependencies and transport unchanged.
import {fireportsExamples} from './rc91-fireports-examples.mjs';
export function firefixExamples(){
 const rows=[];
 for(const {id,text} of fireportsExamples().filter(r=>r.id.endsWith('-exact'))){
  const group=id.split('-')[0];
  const port=Number(/ destination \{ ports \{ (\d+) /.exec(text)[1]);
  const src='ports { 50000 }',dst='ports { '+port+' }';
  const literal=value=>'ports { '+value+' }';
  const add=(key,change)=>rows.push(Object.freeze({id:group+'-'+key,text:change}));
  const source=(key,value)=>add(key,text.replace(src,literal(value)));
  const service=(key,value)=>add(key,text.replace(dst,literal(value)));
  service('range-destination',(port-1)+'-'+(port+1));
  service('single-range',port+'-'+port);
  service('duplicate',port+' '+port);
  service('overlap',(port-1)+'-'+(port+1)+' '+port);
  service('beyond',port+'-65536');
  service('wildcard','any');
  source('range-source','49999-50001');
  source('minimum','1');
  source('maximum','65535');
  source('all-ports','1-65535');
  source('from-zero','0-50000');
  source('reverse-source','50001-49999');
  source('negative','-1');
  add('no-source-port',text.replace(' '+src,''));
  add('other-mode',text.replace(/fw-(enforced|staged)-policy/,group==='staged'?'fw-enforced-policy':'fw-staged-policy'));
  add('other-mode-miss',text.replace(/fw-(enforced|staged)-policy/,group==='staged'?'fw-enforced-policy':'fw-staged-policy').replace(src,literal(50001)));
 }
 return Object.freeze(rows);
}
