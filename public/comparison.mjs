// Categories describe observable differences. They never override the controller verdict.
export const categories={
  lostBlock:['Lost block','Confirm that the newly permitted request is intended. Inspect enforcement mode, staging and the matching violation actions.'],
  newBlock:['New block','Check for an unintended denial of legitimate traffic. Review the matching rules and thresholds.'],
  routing:['Simulator mismatch','Check simulator selection, request integrity and forwarding rules on the VE.'],
  response:['Response changed','Review the HTTP status, selected response headers and body checks on the VE.'],
  baseline:['Original mismatch','Reproduce the original behavior before interpreting any draft differences.'],
  unknown:['Needs review','Resolve missing evidence, unsupported checks or incomplete request data and repeat the comparison.'],
  changed:['Finding changed','Review which checks changed while the block outcome stayed the same.'],
  same:['No observed change','Only the observed requests and checks are covered.']
};
export const signals={
  transport:'Transport or session failure',evidence:'Missing or conflicting WAF evidence',
  receipts:'Unexpected simulator receipt count',backend:'Unexpected simulator backend',
  request:'Simulator request mismatch',status:'HTTP status changed',headers:'Selected response headers changed',
  body:'Response body changed',decision:'WAF decision changed'
};
export function violationDelta(a,b){
  if(!Array.isArray(a.violations)||!Array.isArray(b.violations))return null;
  return {added:b.violations.filter(x=>!a.violations.includes(x)),removed:a.violations.filter(x=>!b.violations.includes(x))};
}
export function classifyLive({expected,baseline:a,candidate:b}){
  if(!a.valid||a.decision==='unknown'||a.decision!==expected)return 'baseline';
  if(b.decision==='unknown'||b.signals?.some(x=>['transport','evidence'].includes(x)))return 'unknown';
  if(b.decision!==a.decision)return b.decision==='block'?'newBlock':'lostBlock';
  if(b.signals?.some(x=>['backend','request','receipts'].includes(x)))return 'routing';
  if(b.status!==a.status||b.signals?.some(x=>['status','headers','body'].includes(x)))return 'response';
  if(!b.valid)return 'unknown';
  const diff=violationDelta(a,b);
  return diff&&(diff.added.length||diff.removed.length)?'changed':'same';
}
export function classifyLocal(c){
  if(c.review)return 'unknown';
  if(c.before.result!==c.after.result){
    if(c.before.result==='Block flag')return 'lostBlock';
    if(c.after.result==='Block flag')return 'newBlock';
  }
  return c.changed?'changed':'same';
}
export function summarize(cases){
  const groups=[];
  for(const category of Object.keys(categories)){
    const rows=cases.filter(c=>c.category===category);
    if(!rows.length)continue;
    const reasons=new Map();
    for(const row of rows)for(const key of new Set(row.signals||[]))reasons.set(key,(reasons.get(key)||0)+1);
    groups.push({category,count:rows.length,examples:rows.slice(0,3).map(c=>c.id),
      reasons:[...reasons].sort((a,b)=>b[1]-a[1]).map(([code,count])=>({code,count}))});
  }
  return groups;
}
export function showSummary(el,box,select,groups,local=false){
  box.replaceChildren();box.className='compareSummary';
  select.replaceChildren(new Option('All results','all'));
  if(local){
    select.add(new Option('Changed only','changed'));
    select.add(new Option('Needs review','review'));
  }
  const issues=groups.filter(g=>g.category!=='same');
  box.append(el('strong',issues.length?'What to review first':'No differences detected in the checks that ran'));
  const list=el('ul');
  for(const g of groups){
    const [name,advice]=categories[g.category];
    const label=name+(local&&['lostBlock','newBlock'].includes(g.category)?' flag':'')+' · '+g.count;
    select.add(new Option(label,'group-'+g.category));
    if(g.category==='same'&&issues.length)continue;
    const li=el('li');
    li.append(el('b',label),el('p',advice));
    const reasons=g.reasons.slice(0,4).map(r=>(signals[r.code]||r.code)+' × '+r.count);
    if(reasons.length)li.append(el('span',reasons.join(' · ')));
    list.append(li);
  }
  box.append(list);
}
