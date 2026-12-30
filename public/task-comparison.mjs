import {reviews as system} from './platform-task-review.mjs';
import {reviews as waf,renderWafReview} from './waf-task-review.mjs';
import {reviews as sslo} from './sslo-task-review.mjs';

import {reviews as service,renderTemplateExample} from './service-task-review.mjs';
import {reviews as access} from './access-task-review.mjs';
import {reviews as reporting} from './reporting-task-review.mjs';

const reviews=[...system,...waf,...sslo,...service,...access,...reporting];
export function comparisonFor(module,task){
 return reviews.find(r=>r.module===module&&r.task===task);
}
// Keep these drafts out of the plan, the live adapter and browser storage.
export function taskComparison({module,task,content,el,drafts,work,dialog,$,download}){
 const spec=comparisonFor(module,task);
 if(!spec)return;
 if(module==='app'&&task==='Template')renderTemplateExample(content,el);
 if(module==='asm'&&work?.state){
  renderWafReview({content,el,work,dialog,task,download,...(task==='WAF policy'?{}:{$})});
 }
 const statistics=module==='analytics'&&task==='Statistics';
 if(statistics){
  const summary=el('section');
  summary.className='planVerify';
  summary.append(el('h3','Recorded traffic on two BIG-IP VEs'),
   el('p','TMOS 17.5.1.6 · 12 intervals · Windows, Linux and Docker'),
   el('strong','384 of 384 requests matched the TMM counters'),
   el('p','Each interval included 16 ordinary and 16 traced HTTP requests to the isolated test service. Both groups started after 25 idle seconds. TMM recorded 32 new requests and 32 client connections in each interval. The clients reported no failures.'),
   el('p','Read-only comparison. No live connection, counter reset or rollback is required.'));
  content.append(summary);
 }
 const panel=el('details'),report=el('div');
 panel.className='planVerify';
 panel.append(el('summary',statistics?'Compare your counter readings':'Compare settings and review recovery'));
 panel.append(el('p','Local example only. Replace the example with sanitized settings. Keep credentials and exports out. This comparison stays in this tab and cannot authorize deployment.'));
 const entry=el('label','Settings for comparison (JSON)'),input=el('textarea');
 const key='compare/'+module+'/'+task;
 const example=JSON.stringify(spec.example,null,2);
 input.value=drafts.get(key)??example;
 input.rows=10;
 input.spellcheck=false;
 input.autocomplete='off';
 input.maxLength=65536;
 entry.append(input);
 report.setAttribute('aria-live','polite');
 input.oninput=()=>{
  drafts.set(key,input.value);
  report.replaceChildren();
 };
 const compare=el('button','Compare settings');
 compare.type='button';
 compare.onclick=()=>{
  report.replaceChildren();
  try{
   if(input.value.length>65536)throw Error('Use at most 65,536 characters.');
   let data;
   try{data=JSON.parse(input.value)}catch{throw Error('Check the JSON syntax against the example.')}
   const result=spec.review(data);
   const heading=el('strong',result.status==='BLOCK'?'Resolve these issues':statistics?'Readings match the supplied traffic limits':'Review required');
   if(result.status==='BLOCK')heading.className='bad';
   report.append(heading);
   for(const [title,items] of [['Proposed changes',result.changes],['Blockers',result.blockers],['Warnings',result.warnings],['Recovery requirements',result.restore]]){
    if(!items?.length)continue;
    const list=el('ul');
    for(const item of items)list.append(el('li',item));
    report.append(el('h4',title),list);
   }
   if(!statistics)report.append(el('p','MCPD acceptance and rollback remain unverified.'));
  }catch(e){
   const message=el('p',e.message);
   message.className='bad';
   report.append(message);
  }
 };
 panel.append(entry,compare,report);
 content.append(panel);
}
