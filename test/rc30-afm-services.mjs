import {createHash} from 'node:crypto';

const hash=text=>createHash('sha256').update(text).digest('hex');
export const afmMatrix=[];
export const controls=[];
function add(module,text){
 const index=afmMatrix.length,sha256=hash(text);
 if(!text.endsWith('\n')||text.includes("'")||afmMatrix.some(r=>r.sha256===sha256||r.module===module))throw Error(module);
 afmMatrix.push(Object.freeze({module,index,text,sha256}));
 return index;
}

// Detached policies only. No attachment to a live traffic context.
for(const protocol of ['tcp','udp','icmp'])for(const action of ['accept','drop']){
 const rule='qa_flow { action '+action+' ip-protocol '+protocol+' }';
 const list='security firewall rule-list /Common/qa_set { rules { '+rule+' } }\n';
 const policy=body=>'security firewall policy /Common/qa_policy { rules { '+body+' } }\n';
 const label=['afm',protocol,action].join('/');
 add(label+'/list',list);
 add(label+'/inline',policy(rule));
 const bound=list+policy('qa_reference { rule-list /Common/qa_set }');
 const good=add(label+'/linked',bound);
 if(action==='drop'){
   const bad=add(label+'/missing',bound.replace('rule-list /Common/qa_set }','rule-list /Common/qa_absent }'));
   controls.push(Object.freeze({bad,good,reason:'Reference the declared /Common/qa_set rule list in the detached firewall policy.'}));
 }
}
Object.freeze(controls);
Object.freeze(afmMatrix);
export const afmMatrixPin=hash(JSON.stringify(afmMatrix));
