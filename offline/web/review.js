// Review artifacts contain curated evidence. Render untrusted names as text only.
function showReview(r){
 const c=r.change_report;if(!c)return;
 const gate=c.rollback.gate;
 const title=s=>String(s??'Unknown').toLowerCase().replaceAll('_',' ').replace(/^./,x=>x.toUpperCase());
 const card=el('section','');card.className='panel';card.id='changeReview';card.dataset.band=c.band;
 const box=(cls,t='div')=>{const x=el(t,'');x.className=cls;return x};
 const head=box('row'),tag=box('reviewLabel'),headline=el('strong',({BLOCK:'Change blocked',REVIEW:'Review required',NO_CHANGE:'No net change',READY_FOR_REVIEW:'Ready for review'})[c.decision]);
 tag.append(headline,el('span',gate.status==='VERIFIED'?'Rollback verified · '+gate.source:'Rollback · '+title(gate.status)));
 const toggle=el('button','View change report');toggle.id='toggleReview';toggle.setAttribute('aria-controls','reviewBody');
 head.append(tag,toggle);card.append(head);
 const grid=box('reviewStats');card.append(grid);
 function metric(label,val,detail){
  const x=box('reviewMetric');x.append(el('small',label),el('strong',val),el('span',detail));grid.append(x)
 }
 metric('Risk score',c.score==null?'Unscored':c.score+' / 100',title(c.band)+' risk');
 const affected=c.impact.virtual_count;
 metric('Affected virtuals',affected??'Unknown',affected==null?'Impact unavailable':mapUnits(c.impact.application_count,'application'));
 const edge=c.pools[0];
 metric('Pool redundancy',edge?((edge.before?.addresses??'New')+' → '+edge.after.addresses):c.pools_checked==null?'Unknown':'—',edge?edge.pool+' · enabled addresses':'No scoped pool data');
 const suite=c.traffic.suite;
 metric('Request testing',suite?suite.pass+' / '+suite.total:c.traffic.flow?title(c.traffic.flow):'No cases',suite?suite.rollback_restored+' restored by rollback':c.traffic.flow?(c.traffic.rollback_matches?'Restored by rollback':'Check the trace'):'No traffic evidence');
 const body=box('reviewBody');body.id='reviewBody';
 const factors=box('reviewReasons');
 for(const f of c.factors){
  const row=box('reviewReason');row.append(el('b','+'+f.points),el('span',f.reason));factors.append(row)
 }
 if(!c.factors.length)factors.append(el('p','No weighted indicators were detected in the modeled scope.'));
 const top=box('row');top.append(el('h2','Change review'),el('small','Policy v1 · Points capped at 100'));
 body.append(top,factors);
 const meta=box('reviewMeta');
 const inputs={};
 for(const [key,label] of [['ticket','Change ID'],['owner','Change owner'],['reviewer','Reviewer']]){
  const field=el('label',label),inp=el('input','');inp.placeholder='Optional';inp.maxLength=96;inp.autocomplete='off';inp.id='review-'+key;
  field.append(inp);meta.append(field);inputs[key]=inp
 }
 body.append(meta);
 const controls=box('controls');
 function artifact(){
  const metadata=Object.fromEntries(Object.entries(inputs).map(([key,x])=>[key,x.value.trim()]).filter(([,v])=>v));
  return Object.keys(metadata).length?{...c,metadata}:c
 }
 const jsonButton=el('button','Export review JSON');jsonButton.id='reviewExport';
 jsonButton.onclick=()=>save('change-review.json',JSON.stringify(artifact(),null,2));
 const printable=el('button','Save printable report');printable.id='reviewPrint';printable.className='primary';
 printable.onclick=()=>save('change-review.html',reviewDocument(artifact(),headline.textContent));
 controls.append(jsonButton,printable);body.append(controls);addBundle(r,controls,body);
 const evidence=el('details','');evidence.append(el('summary','Review evidence and input fingerprints'));
 const details=el('div','');details.className='reviewEvidence';reviewEvidence(details,c);evidence.append(details);body.append(evidence,el('small',c.scope));
 card.append(body);
 function open(on){body.hidden=!on;toggle.setAttribute('aria-expanded',on);toggle.textContent=on?'Hide change report':'View change report'}
 toggle.onclick=()=>open(body.hidden);
 open($('demoType').value==='risk'||c.decision==='BLOCK');
 $('reviewHost').replaceChildren(card)
}
function reviewEvidence(root,c){
 const text=v=>v==null?'Unknown':String(v);
 const table=(label,cols,entries)=>{
  if(!entries.length)return;
  root.append(el('h3',label));
  const t=el('table',''),head=t.createTHead().insertRow(),body=t.createTBody();
  for(const name of cols)head.append(el('th',name));
  for(const line of entries){const row=body.insertRow();for(const v of line)row.append(el('td',text(v)))}
  root.append(t)
 };
 const b=c.rollback;
 table('Verification',['Check','Result'],[
 ['Mode',c.mode],['Target TMOS',c.target],['Strict coverage',c.strict?'On':'Off'],['Forward checks',c.forward_status],['Combined checks',c.status],
 ['Required rollback',b.gate.status+' · '+b.gate.source],['Supplied replay',b.manual],['Generated replay',b.generated],['Transaction journal undo',b.journal||'Not applicable'],
 ['Baseline objects',c.baseline_objects],['Net changes',c.net_changes],['Coverage gaps',c.coverage_gaps],['Findings',c.finding_count],
 ['Potential application impact',c.impact.application_count],['Untested virtuals',c.impact.untested_virtuals],
 ['Scoped pools',c.pools_checked]
 ]);
 table('Configuration changes',['Object','Action','Indicator'],c.changes.map(x=>[x.object,x.action,x.signal||'—']));
 table('Configured backend addresses',['Pool','Before','After','Disabled members','Unresolved','Indicator'],c.pools.map(p=>[p.pool,p.before?.addresses??'New',p.after.addresses,p.after.disabled,p.after.unresolved,p.condition]));
 table('Affected virtual servers',['Virtual'],(c.impact.virtuals||[]).map(v=>[v]));
 table('Traffic checks',['Measure','Result'],Object.entries(c.traffic.suite||c.traffic).filter(([,v])=>v!=null));
 table('Recorded findings',['Code','Count'],Object.entries(c.finding_codes));
 table('Input fingerprints · SHA-256',['Input','Digest'],Object.entries(c.sha256).filter(([,v])=>v));
}
function reviewDocument(c,headline){
 const root=el('main','');root.append(el('small','BIG-IP OFFLINE  /  '+c.version+'   ·   '+new Date().toISOString()),el('h1','Change review'),el('h2',headline+'  ·  '+(c.score??'Unscored')+'  ·  '+c.band));
 const m=c.metadata||{};
 root.append(el('p','Change ID  '+(m.ticket||'________')+'     ·     Owner  '+(m.owner||'________')+'     ·     Reviewer  '+(m.reviewer||'________')));
 root.append(el('p',c.scope),el('h3','Risk indicators · maximum 100 points'));
 for(const f of c.factors)root.append(el('p','+'+f.points+'   '+f.reason));
 if(!c.factors.length)root.append(el('p','No weighted indicators detected.'));
 reviewEvidence(root,c);
 const sign=el('section','');sign.append(el('h3','Change control'));
 sign.append(el('p',c.decision==='BLOCK'?'Blocked. Resolve the findings and rerun verification before approval.':'Record the independent decision in your change system. Verify the target state and recovery plan first.'));
 sign.append(el('p','Review notes ____________________________________________'),el('p','Reviewer ___________________     Date ___________________'));
 root.append(sign);
 return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Offline change review</title><style>body{font:14px/1.45 system-ui;color:#193149;margin:5% auto;max-width:900px;padding:0 3%;overflow-wrap:anywhere}h1{margin:6px 0}h2{padding:12px 0;border-block:2px solid #244764}h3{margin:22px 0 6px;break-after:avoid}table{border-collapse:collapse;width:100%;font-size:13px}td,th{padding:5px 9px;border:1px solid #cbd6df;text-align:left}th{background:#edf2f7}tr,section{break-inside:avoid}p{margin:7px 0}small{letter-spacing:1px}@media print{body{font-size:10pt;margin:0}table{font-size:9pt}}</style></head><body>'+root.outerHTML+'</body></html>'
}
