const suiteEnabled=$('suiteEnabled'),suiteText=$('suiteText');
function clearSuite(){
 suiteEnabled.checked=false;$('suiteInputs').hidden=true;suiteText.value='';
 $('suiteName').textContent='Requests · 8 MiB maximum'
}
function showSuiteInput(){
 if(suiteEnabled.checked){$('flowEnabled').checked=false;flowState()}
 $('suiteInputs').hidden=!suiteEnabled.checked;
 resetResult()
}
suiteEnabled.onchange=showSuiteInput;
$('flowEnabled').addEventListener('change',()=>{
 if($('flowEnabled').checked){suiteEnabled.checked=false;$('suiteInputs').hidden=true}
});
suiteText.oninput=()=>{revision++;$('suiteName').textContent='Edited requests';resetResult()};
$('suiteFile').onchange=async e=>{
 const file=e.target.files[0];e.target.value='';if(!file)return;
 const rev=++revision;reading=true;resetResult();
 try{
  if(file.size>8388608)throw Error();
  const input=new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer());
  if(rev!==revision)return;
  if(!input.trim()||input.includes('\0'))throw Error();
  suiteText.value=input;$('suiteName').textContent=file.name
 }catch{
  if(rev!==revision)return;
  suiteText.value='';$('suiteName').textContent='Requests';
  $('notice').textContent='Choose a nonempty UTF-8 CSV or JSON file up to 8 MiB.'
 }finally{if(rev===revision){reading=false;toggles()}}
};
$('csvTemplate').onclick=()=>save('requests.csv',%%CASES_CSV%%);
$('jsonTemplate').onclick=()=>save('requests.json',%%CASES_JSON%%);
function showSuite(r){
 const s=r.suite,host=$('suiteReport');host.replaceChildren();
 const box=el('section','');box.className='panel';host.append(box);
 const head=el('div','');head.className='row';
 const title=el('div','');title.className='controls';
 const chip=(status,label)=>{const e=el('span',label);e.dataset.verdict=status;e.className='chip';return e};
 title.append(el('h2',s.baseline_only?'Baseline requests':'Traffic regression'),chip(s.status,s.status.replace('_',' ')));
 head.append(title);box.append(head);
 if(s.status==='NOT_RUN'){box.append(el('p',s.reason));return}
 const download=el('button','Export report');download.onclick=()=>save('regression-report.json',JSON.stringify(r,null,2));head.append(download);
 const c=s.summary,cards=el('div','');cards.className='suiteCards';
 for(const [label,value,status] of [['Requests',s.total],['Passed',c.pass,'PASS'],['Review',c.review,c.review?'REVIEW':''],['Failed',c.fail,c.fail?'FAIL':''],['Affected apps',s.affected_applications+' / '+s.applications.length]]){
  const card=el('div','');card.dataset.verdict=status||'';card.append(el('b',value),el('span',label));cards.append(card)
 }
 box.append(cards);
 const stats=['Overall '+r.status,'Verification before suite '+s.verification_status];
 if(!s.baseline_only)stats.push(c.broken+' broken route'+(c.broken===1?'':'s'),c.unexpected_pools+' unplanned pool change'+(c.unexpected_pools===1?'':'s'));
 if(s.rollback_traced)stats.push('Rollback restored '+c.rollback_restored+' of '+s.total+' paths');
 box.append(el('p',stats.join(' · ')),el('small',s.scope));
 const filters=el('div','');filters.className='suiteFilters';
 function select(id,label,opts){
  const input=el('select','');input.id=id;input.setAttribute('aria-label',label);
  for(const [k,v] of opts)input.add(new Option(v,k));
  filters.append(input);return input
 }
 const verdict=select('caseFilter','Result filter',[['','All results'],['FAIL','Failed'],['REVIEW','Review'],['BROKEN','Broken routes'],['UNEXPECTED_POOL','Unplanned pool switches'],['MISMATCH','Assertion mismatches'],['DIFFERENT','Rollback differences'],['CHANGED_PATH','Changed paths'],['PASS','Passed']]);
 const app=select('appFilter','Application filter',[['','All applications'],...s.applications.map(a=>[a.application,a.application+' · '+a.total+(a.total===1?' test · ':' tests · ')+a.fail+' failed · '+a.review+' review'])]);
 const search=el('input','');search.id='caseSearch';search.type='search';search.autocomplete='off';search.setAttribute('aria-label','Search requests');search.placeholder='Search ID, hostname, path or pool';filters.append(search);
 const results=el('div','');results.className='suiteList';
 const pager=el('div','');pager.className='row suitePager';
 box.append(filters,results,pager);
 const ordered=s.cases.slice().sort((a,b)=>({FAIL:0,REVIEW:1,PASS:2}[a.status]-{FAIL:0,REVIEW:1,PASS:2}[b.status]));
 let page=0;const limit=12;
 const label=t=>t?.outcome==='POOL'?t.pool:t?.outcome?.replaceAll('_',' ')||'—';
 function render(){
  const q=search.value.toLowerCase(),filter=verdict.value;
  const list=ordered.filter(c=>(!filter||filter===c.status||filter===c.result||filter===c.rollback||filter==='CHANGED_PATH'&&c.changed_fields.length)
  &&(!app.value||app.value===c.application)&&(!q||[c.id,c.application,c.request.hostname,c.request.path,c.request.destination,c.before.pool,c.after?.pool,c.before.virtual,c.after?.virtual].some(text=>text?.toLowerCase().includes(q))));
  const start=page*limit;
  results.replaceChildren();pager.replaceChildren();
  const cols=el('div','');cols.className='cols';
  for(const name of ['Case / application','Result','Baseline',s.baseline_only?'Expected':'Proposed','Rollback'])cols.append(el('span',name));
  results.append(cols);
  for(const c of list.slice(start,start+limit)){
   const d=el('details',''),row=el('summary',''),who=el('span','');
   who.append(el('strong',c.id),el('small',c.application));
   const badge=c.rollback==='DIFFERENT'?'ROLLBACK FAIL':c.rollback==='UNCERTAIN'&&c.status==='REVIEW'?'ROLLBACK REVIEW':c.result.replaceAll('_',' ');
   row.append(who,chip(c.status,badge));
   const expected=Object.entries(c.expected).map(([key,v])=>key+' '+v).join(' · ');
   for(const [key,value] of [['Baseline',label(c.before)],[s.baseline_only?'Expected':'Proposed',s.baseline_only?expected||'—':label(c.after)],['Rollback',c.rollback.replaceAll('_',' ')]]){
    const span=el('span',value);span.dataset.label=key;row.append(span)
   }
   const info=el('div','');info.className='caseInfo';
   const req=c.request;
   info.append(el('strong',c.reason),el('p',[req.source+' → '+req.destination,req.protocol.toUpperCase()+' '+req.port,'Domain '+req.route_domain,req.vlan,req.hostname+req.path,req.query_supplied?'Query omitted':''].filter(Boolean).join(' · ')));
   if(expected)info.append(el('p','Expected · '+expected));
   if(c.rollback_differences.length)info.append(el('p','Rollback differences · '+c.rollback_differences.join(', ')));
   if(c.changed_fields.length)info.append(el('p','Changed · '+c.changed_fields.join(', ')));
   for(const [name,t] of [['Before',c.before],['Proposed',c.after],['Rollback',c.restored]]){
    if(!t)continue;
    info.append(el('p',[name,t.virtual,t.policy,t.rule,label(t),t.member_count!=null?t.member_count+(t.member_count===1?' member':' members'):'',t.snat_type?'SNAT '+(t.snat_pool||t.snat_type):''].filter(Boolean).join(' · ')));
    if(t.member_preview.length){
     const entries=t.member_preview.map(m=>(m.address?.includes(':')?'['+m.address+']':m.address||'?')+':'+m.port+(m.admin_disabled?' (disabled)':''));
     info.append(el('small',entries.join(', ')+(t.member_count>entries.length?' and '+(t.member_count-entries.length)+' more':'')))
    }
    for(const message of t.warnings)info.append(el('p',message))
   }
   d.append(row,info);results.append(d)
  }
  pager.append(el('small',list.length?(start+1)+'–'+Math.min(start+limit,list.length)+' of '+list.length:'No matching requests'));
  if(list.length>limit){
   const nav=el('div','');nav.className='controls';
   for(const [title,step,disabled] of [['Previous',-1,!page],['Next',1,start+limit>=list.length]]){
    const b=el('button',title);b.disabled=disabled;b.onclick=()=>{page+=step;render();filters.scrollIntoView({block:'nearest'})};nav.append(b)
   }
   pager.append(nav)
  }
 }
 verdict.onchange=app.onchange=search.oninput=()=>{page=0;render()};render()
}
