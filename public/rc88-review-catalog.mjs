// Catalog imports are deferred until the first expansion. Opening an entry
// only selects a synthetic example for a new offline verification.
const profiles={'asm,ltm':'ASM + LTM','apm,ltm':'APM + LTM'};
const outcomes={
 ACCEPTED:['accepted','VE accepted'],
 MCPD_REJECTED:['rejected','MCPD rejected'],
 SYNTAX_REJECTED:['rejected','Syntax rejected'],
 INPUT_REJECTED:['rejected','Input rejected'],
 MONITOR_WARNING:['warning','Monitor warning'],
 APM_LOG_WARNING:['warning','APM logging warning']
};
const version='17.5.1.6',build='0.0.25',size=10;
const check=ok=>{if(!ok)throw Error('Catalog mismatch')};
const digest=async text=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',
 new TextEncoder().encode(text))),v=>v.toString(16).padStart(2,'0')).join('');
function element(tag,text='',name=''){
 const node=document.createElement(tag);
 node.textContent=text;
 if(name)node.className=name;
 if(tag==='button')node.type='button';
 return node;
}
function select(options){
 const field=element('select');
 for(const [value,label] of options)field.append(new Option(label,value));
 return field;
}
function label(name,field){
 const node=element('label',name);
 field.setAttribute('aria-label',name);
 node.append(field);
 return node;
}
async function load(){
 const [{default:data},{default:index},{fullLookup},{modeledBaseline}]=await Promise.all([
  import('./rc88-review-catalog-data.mjs'),import('./rc88-full-data.mjs'),
  import('./rc88-full-lookup.mjs'),import('./merge-generator.mjs')
 ]);
 const hashes=Object.keys(index.lookup);
 check(data.length===887&&hashes.length===1353);
 // Pin which examples can be shown, including the eight metadata-only records.
 const manifest=data.map(r=>[r.index,r.modules,r.sha256,r.source,r.label,r.text===null]);
 check(await digest(JSON.stringify(manifest))==='11404b7ab5f8fb27d5b26255d672229b7465b9af9d9cc8dfdf481d7efccb4044');
 const baselines=new Map();
 for(const profile of Object.keys(profiles))baselines.set(profile,await digest(modeledBaseline(profile)));
 function verify(row,baselineSha256,proposalSha256){
  check(row.sha256===proposalSha256&&hashes[row.index]===proposalSha256&&Object.hasOwn(profiles,row.modules));
  const r=fullLookup({version,build,modules:row.modules,baselineSha256,proposalSha256});
  check(r?.strict==='REVIEW'&&!r.conflict&&r.native===row.native&&r.template===row.template&&
   JSON.stringify(r.codes)===JSON.stringify(row.codes)&&JSON.stringify(r.warnings)===JSON.stringify(row.findings));
 }
 const keys=new Set(),counts={accepted:0,rejected:0,warning:0};
 const rows=data.map(item=>{
  const row=structuredClone(item);
  const key=row.modules+'/'+row.index;
  check(!keys.has(key)&&Number.isSafeInteger(row.index)&&Object.hasOwn(outcomes,row.native)&&
   typeof row.source==='string'&&typeof row.label==='string'&&
   (row.text===null||(!row.template&&typeof row.text==='string'&&row.text.length>0&&row.text.length<=65536)));
  verify(row,baselines.get(row.modules),row.sha256);
  keys.add(key);
  const [outcome,title]=outcomes[row.native];
  counts[outcome]++;
  const keywords=[row.index,row.source,row.label,profiles[row.modules],title,...row.codes,...row.findings,
   row.template?'LDAP credentials template':row.text].join(' ').toLowerCase();
  return {row,outcome,title,keywords};
 });
 check(counts.accepted===511&&counts.rejected===364&&counts.warning===12);
 async function validate(row){
  check(!row.template&&!!row.text);
  const base=modeledBaseline(row.modules);
  verify(row,await digest(base),await digest(row.text));
  return base;
 }
 // Refuse to preview an inconsistent catalog, even before a user selects a row.
 await Promise.all(rows.filter(e=>e.row.text!==null).map(e=>validate(e.row)));
 return {rows,validate};
}

function render(shell,{rows,validate},apply){
 const filters=element('div','','catalogFilters actions');
 const search=element('input');
 search.type='search';search.placeholder='Object, source or code';search.maxLength=160;
 const profile=select([['','Both profiles'],...Object.entries(profiles)]);
 const outcome=select([['','All results'],['accepted','Accepted (511)'],['rejected','Rejected (364)'],['warning','Warnings (12)']]);
 const clear=element('button','Clear filters');
 filters.append(label('Search offline reviews',search),label('VE profile',profile),label('VE result',outcome),clear);
 const status=element('p','','catalogStatus');
 status.setAttribute('role','status');
 const list=element('div','','catalogRows'),pager=element('div','','catalogPager actions');
 const prev=element('button','Previous'),next=element('button','Next'),position=element('span');
 pager.append(prev,position,next);
 shell.append(element('p','Recorded on TMOS '+version+' build '+build+
  '. Each result covers one declaration on one VE profile. All require review. These checks use a modeled baseline and cannot establish live recovery.'),
  filters,status,list,pager);
 let page=0,pending=false;
 function entry({row,outcome,title}){
  const card=element('details','','catalogEntry');
  card.append(element('summary',title+' · '+profiles[row.modules]+' · '+row.label+' · '+row.source),
   element('p','Case '+row.index+' · '+row.source+(row.codes.length?' · '+row.codes.join(', '):'')),
   element('p','Offline findings · '+row.findings.join(', ')));
  if(row.text===null){
   card.append(element('p',row.template?'This template used temporary credentials. It cannot be replayed as an exact input.':
    'The declaration is withheld to protect sensitive values. Only its recorded result is available.'));
   return card;
  }
  const run=element('button','Check this example offline'),notice=element('p');
  run.dataset.catalogIndex=String(row.index);
  run.dataset.catalogProfile=row.modules;
  notice.setAttribute('aria-live','polite');
  card.append(element('p',outcome==='accepted'?'The VE accepted this declaration. Rollback remains unverified.':
   'Review the diagnostic before changing the proposal.'),element('pre',row.text,'catalogPreview'),run,notice);
  run.onclick=async()=>{
   if(pending||!card.open||!shell.open)return;
   run.disabled=pending=true;
   notice.textContent='Checking the recorded input…';
   let message='';
   try{
    const baseline=await validate(row);
    if(!card.isConnected||!card.open||!shell.open||shell.closest('[hidden]'))return;
    const applied=await apply(row.modules,baseline,row.text);
    if(!applied)message='Example not loaded. Your inputs are unchanged.';
   }catch{
    message='Unable to verify this example. Reload Studio and retry.';
   }finally{
    pending=run.disabled=false;
    notice.textContent=message;
   }
  };
  return card;
 }
 function show(){
  const terms=search.value.toLowerCase().trim().split(/\s+/);
  const hits=rows.filter(e=>(!outcome.value||outcome.value===e.outcome)&&
   (!profile.value||profile.value===e.row.modules)&&terms.every(t=>e.keywords.includes(t)));
  const start=page*size,end=Math.min(start+size,hits.length);
  status.textContent=hits.length?'Showing '+(start+1)+'–'+end+' of '+hits.length+' reviews.':'No matching reviews. Try another code or clear the filters.';
  list.replaceChildren(...hits.slice(start,end).map(entry));
  pager.hidden=hits.length<=size;
  prev.disabled=page===0;next.disabled=end>=hits.length;
  position.textContent='Page '+(page+1)+' of '+Math.ceil(hits.length/size);
 }
 search.oninput=profile.onchange=outcome.onchange=()=>{page=0;show()};
 clear.onclick=()=>{profile.value=outcome.value=search.value='';page=0;show();search.focus()};
 function turn(delta){
  page+=delta;show();
  const first=list.querySelector('summary');
  first?.focus();
  first?.scrollIntoView({block:'nearest'});
 }
 prev.onclick=()=>turn(-1);next.onclick=()=>turn(1);
 show();
}

export async function mountCatalog(root,apply){
 const shell=element('details','','reviewCatalog');
 shell.append(element('summary','Browse 887 offline reviews'));
 root.replaceChildren(shell);
 shell.ontoggle=async()=>{
  if(!shell.open)return;
  shell.ontoggle=null;
  const note=element('p','Checking the local catalog…');
  shell.append(note);
  try{
   const catalog=await load();
   render(shell,catalog,apply);
   note.remove();
  }catch{
   note.textContent='The local review catalog could not be verified. Reload Studio and retry.';
  }
 };
}
