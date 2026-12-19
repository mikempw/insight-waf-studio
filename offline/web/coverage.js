function showCoverage(host,r,baseline=false,undo=false){
 const c=r.coverage;
 if(!c)return;
 const box=el('div','');box.className='coverage';box.id=undo?'rollbackCoverage':baseline?'baselineCoverage':'resultCoverage';
 const row=el('div','');row.className='row';
 const name=undo?'Rollback coverage':baseline?'Baseline coverage':(r.strict?'Strict coverage':'Coverage');
 const pct=c.percent===null?'No objects in scope':c.percent+'% clear';
 row.append(el('strong',name),el('strong',pct));
 box.append(row);
 if(c.in_scope){
  const bar=el('progress','');bar.max=c.in_scope;bar.value=c.clear;
  bar.setAttribute('aria-label',name);
  const where=undo?'the rollback and its dependencies':c.scope==='configuration'?'the configuration':'the change and its dependencies';
  box.append(bar,el('p',c.clear+' of '+c.in_scope+' objects in '+where+' have no known gaps or findings.'));
  const d=el('details','');
  d.append(el('summary',c.gap_count?('Review '+c.gap_count+' object'+(c.gap_count===1?'':'s')+' · '+c.indexed_only+' indexed only'):'What counts as clear?'));
  d.append(el('p','Each local object counts once. Clear means the implemented offline checks raised no issues. The percentage does not predict appliance acceptance. Indexed objects have no detailed model.'));
  if(c.gap_count){
   d.append(el('small',Object.entries(c.by_kind).map(([kind,n])=>kind+' × '+n).join('  ·  ')));
   for(const g of c.gaps){
    const entry=el('article','');
    const fields=g.fields_on_line.length?' · Fields on line '+g.fields_on_line.join(', '):'';
    entry.append(el('strong',g.object+(g.removed?' (removed)':'')),el('small',g.source+(g.line?' line '+g.line:'')+fields),el('code',g.codes.join(' · ')));
    if(g.codes.includes('IRULE_STATIC'))entry.append(el('p','Literal references checked. Tcl execution and runtime decisions require review.'));
    if(g.codes.includes('LTM_POLICY_SCOPE'))entry.append(el('p','Check policy matching, rule order and published behavior on the intended release.'));
    d.append(entry);
   }
   if(c.truncated)d.append(el('p','Showing the first 500 objects. Totals include all gaps.'));
  }
  box.append(d);
 }
 host.append(box);
}
