import {readiness} from './readiness.mjs';
import {applications} from './applications.mjs';
import {changeWizard} from './change-wizard.mjs';
import {verification} from './verification.mjs';
import {cveReview} from './cve.mjs';
import {firstRun} from './setup.mjs';
import {reports,rehearsalReviews} from './reports.mjs';
import {provision} from './provision.mjs';
import {liveReplay} from './live.mjs';
import {revisionDialog} from './revisions.mjs';
import {wizard} from './wizard.mjs';
import {workspace} from './workspace.mjs';
import {playback} from './playback.mjs';
import {devices} from './devices.mjs';
import {defaults,compile,fromJSON,methods,templates,protections,flags,proposal,check} from './policy.mjs';
import {ingest} from './import.mjs';
const $=id=>document.getElementById(id);
function el(tag,text=''){
  const n=document.createElement(tag);
  n.textContent=text;
  return n;
}
function msg(s,bad=false){
  $('notice').textContent=s;
  $('notice').className=bad?'error':'';
  $('notice').hidden=!s;
  if(s)window.scrollTo(0,0);
}
function click(id,fn){
  $(id).onclick=async()=>{
    msg('');
    try{await fn()}catch(e){msg(e.message,true)}
  };
}
function download(name,text,type='application/json'){
  const link=el('a');
  link.href=URL.createObjectURL(new Blob([text],{type}));
  link.download=name;link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),2000);
}
const pretty=x=>JSON.stringify(x,null,2)+'\n';
const jsonDownload=(name,data)=>download(name+'.json',pretty(data));
function box(value,desc,onchange){
  const b=el('input');
  b.type='checkbox';b.checked=value;b.setAttribute('aria-label',desc);
  b.onchange=()=>onchange(b.checked);
  return b;
}
const offlineEdition=document.documentElement.dataset.edition==='offline';
let session='';
if(!offlineEdition)try{session=sessionStorage.getItem('studio.session')||''}catch{}
function rememberSession(){
  try{
    if(session)sessionStorage.setItem('studio.session',session);
    else sessionStorage.removeItem('studio.session');
  }catch{} // Restricted browsers can still work until this page closes.
}
let state=null,pending=null,plan=null,source=null,page=0;
const authMode=document.documentElement.dataset.auth||'lab';
const reporting=reports({$,el,api,download});
const inbox=rehearsalReviews({$,el,api,authMode});
if(authMode!=='lab'){
  $('labLogin').hidden=true;
  $('tokenLabel').textContent='Personal Studio token';
  $('tokenPrompt').hidden=authMode==='proxy';
  $('loginHint').textContent=authMode==='proxy'?'Continue with your organization’s signed-in account. Signing out of Studio leaves the organization session active.':'Use your individual Studio token. BIG-IP credentials belong on the device screen.';
  if(authMode==='proxy')$('connect').textContent='Continue with SSO';
}
async function api(path,obj={},operator=''){
  const r=await fetch('/api/'+path,{method:'POST',headers:{...(operator?{Authorization:'Bearer '+operator}:{'X-Studio-Session':session}),
    'Content-Type':'application/json'},body:JSON.stringify(obj)});
  if(r.headers.get('X-Studio-Health')==='degraded')$('storageAlert').hidden=false;
  else if(path==='session'&&r.ok)$('storageAlert').hidden=true;
  const data=await r.json();
  if(r.status===401 && !operator && path!=='session')signOut(true);
  if(!r.ok)throw Object.assign(Error(data.error||'Request failed'),{step:data.step});
  return data;
}
async function refresh(){
  state=await api('state');
  $('status').textContent=state.livePlans?'Live operator':state.demo?'Signed in':'Review only';
  $('access').textContent='Sign out';
  const identity=state.identity;
  inbox.identify(identity);
  $('openReports').hidden=!identity?.audit;
  $('setupStart').hidden=!!identity&&identity.role!=='admin';
  $('approvedHosts').replaceChildren(...(state.approvedHosts||[]).map(host=>new Option(host,host)));
  if(identity&&identity.mode!=='lab'){
    document.body.dataset.role=identity.role;
    $('status').textContent=identity.user+' · '+identity.role;
    $('status').title=$('status').textContent;
    $('veStart').hidden=$('veTest').hidden=identity.role!=='admin';
    $('checkRecovery').hidden=!['admin','operator'].includes(identity.role);
  }
  versions();fleet();
}
function secured(fn){
  if(offlineEdition)return msg('This action requires the connected edition. Use local files in Studio Offline.',true);
  if(!session){
    pending=fn;
    $('authError').textContent='';
    $('login').showModal();
    return;
  }
  return fn();
}
click('close',()=>{pending=null;$('token').value='';$('login').close()});
$('login').oncancel=()=>{pending=null;$('token').value=''};
function signOut(expired=false){
  appWorkspace.clear();changeFlow.clear();verifier.clear();
  delete document.body.dataset.role;$('status').title='';
  cves.clear();setup.clear();$('approvedHosts').replaceChildren();$('setupStart').hidden=false;
  inbox.clear();reporting.clear();$('openReports').hidden=true;
  $('veStart').hidden=$('veTest').hidden=$('checkRecovery').hidden=false;
  session='';rememberSession();state=null;pending=null;
  $('status').textContent='Local editor';$('access').textContent='Sign in';
  for(const id of ['versions','devices','revision','activity','cases','verdict','fleetMode'])$(id).replaceChildren();
  revisions.close();ve.clear();live.clear();browserDevices.clear();clearSandbox();traffic.clear();$('pairNames').textContent='';$('hashes').value='';
  if(!expired){work.clear();load(defaults());resetFile();$('file').value=''}
  invalidate();guide.signedOut(expired);
  if(expired)msg('Session expired. Save or clear your local drafts. Sign in again to reconnect devices.',true);
}
click('access',async()=>{
  if(!session)return secured(()=>{});
  if(!guide.discard()||!canReplace()||!work.permit())return;
  try{await api('logout')}finally{signOut()}
});
click('connect',async()=>{
  const operator=$('token').value.trim();$('token').value='';
  $('connect').disabled=true;
  try{
    check(authMode==='proxy'||operator,'Enter your Studio token.');
    session=(await api('session',{},operator)).session;
    rememberSession();await refresh();
  }catch(e){session='';rememberSession();$('authError').textContent=e.message;return}
  finally{$('connect').disabled=false}
  $('login').close();
  const fn=pending;pending=null;
  if(fn)await fn();
});
$('token').onkeydown=e=>{if(e.key==='Enter')$('connect').click()};
function tab(id,opened=false){
  if(opened)return guide.opened();
  return guide.advanced(id);
}
function show(id){
  msg('');
  if(['sources','history','fleet'].includes(id)&&!session)return secured(()=>show(id));
  live.leave();
  if(id==='lab')traffic.enter();
  if(id==='sources')browserDevices.enter();else browserDevices.leave();
  document.querySelectorAll('main section').forEach(s=>s.hidden=s.id!==id);
  document.querySelectorAll('[data-tab]').forEach(b=>b.setAttribute('aria-current',String(b.dataset.tab===id)));
  window.scrollTo(0,0);
}
document.querySelectorAll('[data-tab],[data-go]').forEach(b=>b.onclick=()=>tab(b.dataset.tab||b.dataset.go));
for(const [k,v] of Object.entries(templates))$('template').add(new Option(v,k));
let draft;
function current(){
  return {...draft,name:$('name').value,template:$('template').value,
    mode:document.querySelector('[name=mode]:checked').value,
    paths:$('paths').value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean)};
}
function preview(){
  try{
    const d=current(),doc=compile(d);
    $('json').textContent=pretty(doc);
    $('summary').textContent=(d.mode==='blocking'?'Blocking':'Monitor only')+' · '+d.methods.length+' methods · '+d.paths.length+' paths';
  }catch(e){$('json').textContent=e.message;$('summary').textContent='Check settings'}
}
function load(d){
  draft=structuredClone(d);
  $('name').value=d.name;$('template').value=d.template;$('paths').value=d.paths.join('\n');
  document.querySelector('[name=mode][value='+d.mode+']').checked=true;
  $('methods').replaceChildren();
  for(const m of methods){
    const label=el('label');
    const input=box(d.methods.includes(m),m,v=>{
      draft.methods=v?[...draft.methods,m]:draft.methods.filter(x=>x!==m);
      preview();
    });
    input.disabled=['GET','POST'].includes(m);
    label.append(input,m);$('methods').append(label);
  }
  $('rows').replaceChildren();
  for(const r of draft.violations){
    const tr=el('tr');tr.append(el('td',protections[r.name]));
    for(const flag of flags){
      const cell=el('td');
      cell.append(box(r[flag],protections[r.name]+' '+flag,v=>{r[flag]=v;preview()}));tr.append(cell);
    }
    $('rows').append(tr);
  }
  preview();
}
$('editor').oninput=preview;
click('reset',()=>load(defaults()));
click('export',()=>jsonDownload(current().name,compile(current())));
click('save',()=>{
  const d=current();compile(d);
  return secured(async()=>{
    const rec=await api('save',{draft:d});await refresh();
    msg(rec.doc.policy.name+' · Revision '+rec.n+' saved.');
  });
});
function versions(){
  $('versions').replaceChildren();
  if(!state.versions.length)$('versions').append(el('p','Save a builder policy to start revision history.'));
  for(const r of state.versions){
    const div=el('div');div.className='item';
    const actions=el('div');actions.className='actions';
    const link=(label,fn)=>{const b=el('button',label);b.onclick=fn;actions.append(b)};
    link('Edit a copy',()=>{load(fromJSON(r.doc));tab('editor')});
    link('Open in workspace',()=>work.open(pretty(r.doc),'Revision '+r.n));
    link('Export JSON',()=>jsonDownload(r.doc.policy.name+'-v'+r.n,r.doc));
    link('Distribute',()=>{invalidate();$('revision').value=r.id;tab('fleet')});
    div.append(el('b',r.doc.policy.name+' · v'+r.n+' · '+r.doc.policy.enforcementMode),
      el('p',new Date(r.time).toLocaleString()+' · SHA-256 '+r.hash),actions);
    $('versions').append(div);
  }
}
function canReplace(){
  return !source || !source.fields.some(f=>f.value!==f.original) || confirm('Discard unsaved changes in the import editor?');
}
function displayExport(raw,label){
    const parsed=ingest(raw);
    resetFile();source={...parsed,raw};
    $('loaded').hidden=false;$('expandImport').disabled=false;$('download').disabled=false;
    $('importName').textContent=source.name;
    $('stats').textContent=source.format.toUpperCase()+' · '+source.fields.length+' editable values · '+label;
    $('convert').hidden=true;
    if(source.format==='json'){
      try{fromJSON(JSON.parse(raw.trimStart()));$('convert').hidden=false}catch{}
    }
    properties();switches();changes();

}
function metrics(parent,pairs){
  parent.replaceChildren();
  for(const [title,total] of pairs){
    const card=el('div');card.append(el('small',title),el('strong',String(total)));parent.append(card);
  }
}
const work=workspace({$,el,msg,tab,download,metrics,builder:()=>pretty(compile(current())),changed:()=>{verifier.invalidate();live.clear();traffic.changed();invalidate();guide.changed()}});
const traffic=playback({$,el,download,work,metrics});
const ve=provision({$,el,api,secured});
const live=liveReplay({$,el,work,api,secured,download});
const revisions=revisionDialog({api,el,live,work});
const browserDevices=devices({$,el,api,download,revisions,updating:()=>state?.previewUpdate,creation:()=>state?.previewCreate,
  create:d=>guide.create(d),canReplace:work.permit,openCopy(raw,label,connection){
  work.open(raw,label,raw,false,false,connection);
  msg('Opened a local copy from '+label+'. Edits do not change BIG-IP.');
}});
click('expandImport',()=>{
  const candidate=source.output();
  work.open(candidate,$('importName').textContent,source.raw,true,candidate!==source.raw);
});
function resetFile(){
  source=null;$('loaded').hidden=true;$('expandImport').disabled=true;$('download').disabled=true;
  for(const id of ['properties','switches','changes','importName','stats'])$(id).replaceChildren();
  $('search').value='';page=0;
}
click('clear',()=>{resetFile();$('file').value=''});
$('file').onchange=async()=>{
  const file=$('file').files[0];
  if(!file)return;
  if(!canReplace()){$('file').value='';return}
  msg('');
  try{
    check(file.size<=16777216,'File exceeds 16 MiB.');
    const raw=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(await file.arrayBuffer());
    if(file!==$('file').files[0])return;
    displayExport(raw,file.name);
  }catch(e){
    $('file').value='';
    msg(e instanceof TypeError?'Choose UTF-8 JSON or XML instead of a binary or encrypted backup.':e.message,true);
  }
};
function properties(){
  $('properties').replaceChildren();
  for(const f of source.fields.filter(f=>f.type!=='bool')){
    const label=el('label',f.label),input=el(f.type==='mode'?'select':'input');
    if(f.type==='mode')for(const m of ['transparent','blocking'])input.add(new Option(m,m));
    input.value=f.value;
    input.oninput=()=>{f.value=input.value;changes()};
    label.append(input);$('properties').append(label);
  }
}
function switches(){
  const query=$('search').value.toLowerCase();
  const rows=source.fields.filter(f=>f.type==='bool' && f.label.toLowerCase().includes(query));
  $('switches').replaceChildren();
  for(const f of rows.slice(page*15,page*15+15)){
    const label=el('label');
    label.append(box(f.value,f.label,v=>{f.value=v;changes()}),f.label);$('switches').append(label);
  }
  $('prev').disabled=!page;$('next').disabled=(page+1)*15>=rows.length;
  $('page').textContent=rows.length?'Page '+(page+1)+' of '+Math.ceil(rows.length/15):'No matching flags';
}
$('search').oninput=()=>{page=0;switches()};
click('prev',()=>{page--;switches()});click('next',()=>{page++;switches()});
function changes(){
  const diff=source.fields.filter(f=>f.value!==f.original);
  $('count').textContent=diff.length+' changed values';
  $('changes').replaceChildren();
  for(const f of diff){
    const row=el('div');row.className='item';
    row.append(el('b',f.label),el('p',String(f.original)+' → '+String(f.value)));$('changes').append(row);
  }
}
click('undo',()=>{source.fields.forEach(f=>f.value=f.original);properties();switches();changes()});
click('convert',()=>{load(fromJSON(JSON.parse(source.output().trimStart())));tab('editor')});
click('download',()=>{
  const text=source.output(), round=ingest(text);
  check(round.fields.length===source.fields.length && round.fields.every((f,i)=>f.value===source.fields[i].value),
    'Could not verify these edits. Try a simpler value.');
  download(round.name.replace(/[^\w-]/g,'_')+'-edited.'+source.format,text,'application/'+source.format);
});
click('patch',()=>jsonDownload('replay-mode',proposal(compile(current()),JSON.parse($('hashes').value))));
click('run',()=>secured(async()=>{
  $('run').disabled=true;$('cases').replaceChildren();$('verdict').textContent='Running Rust replay…';
  try{
    const r=await api('replay',{scenario:$('scenario').value});
    $('verdict').textContent=r.verdict+' · '+r.records+' cases · Cleanup verified · Purged';
    $('verdict').className=r.verdict==='PASS'?'':'bad';
    for(const c of r.cases){
      const row=el('tr');
      for(const x of [c.expect,c.baseline,c.candidate,c.valid?'Yes':'No'])row.append(el('td',String(x??'—')));
      $('cases').append(row);
    }
  }catch(e){$('verdict').textContent='Comparison unavailable. '+e.message}
  finally{$('run').disabled=false}
}));
let planEpoch=0;
function invalidate(){
  planEpoch++;plan=null;$('review').hidden=true;$('payload').textContent='';$('confirm').value='';$('stage').disabled=true;
}
function fleet(){
  invalidate();
  $('fleetMode').textContent=state.demo?'Simulated fleet. No network calls to BIG-IP.':state.writeHold||'Review only. Device writes disabled.';
  $('revision').replaceChildren();$('devices').replaceChildren();$('activity').replaceChildren();
  for(const v of state.versions)$('revision').add(new Option(v.doc.policy.name+' · v'+v.n+' · '+v.doc.policy.enforcementMode,v.id));
  $('revision').add(new Option('Current workspace · JSON draft','workspace'));
  $('plan').disabled=false;
  for(const t of state.devices){
    const label=el('label'),b=box(false,t.id,invalidate);b.value=t.id;
    label.append(b,[t.site,t.id,t.host,t.group,t.current].filter(Boolean).join(' · '));$('devices').append(label);
  }
  for(const r of state.activity){
    const div=el('div');div.className='item';
    div.append(el('b',r.device+' · '+r.status),el('p',r.name+' · '+new Date(r.time).toLocaleString()));
    $('activity').append(div);
  }
  if(!state.activity.length)$('activity').append(el('p','No staging activity yet.'));
}
$('revision').onchange=invalidate;
click('plan',async()=>{
  invalidate();
  const ids=[...document.querySelectorAll('#devices input:checked')].map(x=>x.value);
  const id=$('revision').value;
  const epoch=planEpoch;
  const full=id==='workspace';
  check(ids.length,'Select a target device.');
  const p=full?await api('work-plan',{ids,raw:work.pair()[1]}):await api('plan',{ids,id});
  if(epoch!==planEpoch)return;
  plan={...p,id,full,enabled:p.demo&&state.demo&&(full?state.workEnabled:state.enabled)};
  $('targetSummary').textContent=p.name+' → '+p.ids.join(', ')+' · SHA-256 '+p.hash;
  if(p.profiles?.length)$('targetSummary').textContent+=' · '+p.profiles.map(x=>'TMOS '+x.version+' build '+x.build+' · '+(x.schema.length===64?'schema '+x.schema.slice(0,12):x.schema)).join(' / ');
  if(p.findings?.length)$('targetSummary').textContent+=' · Review '+p.findings.length+' workspace findings.';
  if(!p.demo)$('targetSummary').textContent+=' '+state.writeHold;
  $('confirm').disabled=!p.demo;
  $('payload').textContent=p.preview??pretty(p.doc);$('review').hidden=false;
  $('stage').textContent=p.demo?'Simulate staging':'Staging disabled';
  $('review').scrollIntoView({block:'nearest'});
});
$('confirm').oninput=()=>{$('stage').disabled=!plan?.enabled||$('confirm').value!==plan?.name};
click('stage',async()=>{
  check(state.demo&&plan?.demo&&plan.enabled,'Device writes disabled.');
  const {ticket,id,ids,full}=plan;
  const confirm=$('confirm').value;invalidate();
  const r=full?await api('work-stage',{ticket,ids,confirm,raw:work.pair()[1]}):await api('stage',{ticket,id,ids,confirm});await refresh();
  msg(r.results.map(x=>x.device+' · '+x.status).join(' / '),r.results.some(x=>x.status==='Check device'));
});
const cves=cveReview({$,el,api,secured,download,work,role:()=>state?.identity?.role,canEdit:()=>!live.active(),
  reviewDraft:()=>guide.reviewDraft()});
const setup=firstRun({$,el,api,secured,download});
const guide=wizard({$,el,api,revisions,signedIn:()=>!!session,updating:()=>state?.previewUpdate,creation:()=>state?.previewCreate,devices:browserDevices,work,traffic,live,show,secured,msg,invalidate,staging:()=>state?.demo,required:()=>state?.requireTest});
const livePlans=()=>!offlineEdition&&!!session&&state?.livePlans===true;
const verifier=verification({$,work,download,api,secured,livePlans,host:()=>state?.verifyHost});
const changeFlow=changeWizard({$,el,work,verifier,download,api,livePlans});
const appWorkspace=applications({$,el,download,verifier,api,livePlans,offlineEdition});
load(defaults());guide.start();
if(session)refresh().catch(()=>signOut(true));

let sandboxPlan=null, sandboxEpoch=0;
function resetSandbox(){
  sandboxEpoch++;sandboxPlan=null;
  $('sandboxTicket').hidden=true;$('sandboxTest').disabled=true;
  $('sandboxScope').textContent='';$('sandboxConfirm').value='';
}
function clearSandbox(){
  resetSandbox();$('sandboxSummary').replaceChildren();$('sandboxNote').textContent='';$('sandboxTools').hidden=true;
}
function sandboxStatus(message,bad=false){
  $('sandboxNote').textContent=message;$('sandboxNote').className=bad?'bad':'';
}
async function readSandbox(){
  clearSandbox();
  const stamp=sandboxEpoch;
  sandboxStatus('Checking the configured controller…');
  const r=await api('sandbox/status');
  if(stamp!==sandboxEpoch)return;
  const box=$('sandboxSummary'),cards=el('div');cards.className='metrics';box.append(cards);
  metrics(cards,[['Requests',r.records??'—'],['Gaps',r.gaps??'—'],['Cleanup',r.cleanup?'Verified':'Pending'],['Restore',r.restored?'Verified':'Unverified']]);
  const note=r.recovery?'Recovery required. Check the controller before running another test.':
    r.busy?'Operation in progress. Check again for the result.':r.failed?'Operation failed. Inspect the controller.':
    'Current controller report · '+r.verdict+' · '+(r.retention??0)+' seconds remaining';
  sandboxStatus(r.host+' · '+note+(r.writes?'':' · Read-only'),r.recovery||r.failed||r.verdict==='FAIL');
  if(r.cases.length){
    const details=el('details');details.append(el('summary','Results · first '+r.cases.length+' cases'));
    for(const c of r.cases){
      const lane=l=>(l.status??'—')+(l.valid?' valid':' unverified');
      details.append(el('p','#'+c.id+' · Baseline '+lane(c.baseline)+' → Candidate '+lane(c.candidate)));
    }
    box.append(details);
  }
  $('sandboxTools').hidden=!r.writes||r.busy||r.failed||r.recovery||!r.ready||!r.cleanup||r.gaps!==0||r.retention<60;
}
click('sandboxStatus',()=>secured(readSandbox));
$('sandboxMode').onchange=resetSandbox;
click('sandboxReview',async()=>{
  resetSandbox();
  const stamp=sandboxEpoch;
  const p=await api('sandbox/review',{mode:$('sandboxMode').value});
  if(stamp!==sandboxEpoch)return;
  sandboxPlan=p;
  $('sandboxScope').textContent=pretty({controller:p.host,session:p.session,requests:p.records,proposal:p.patch});
  $('sandboxTicket').hidden=false;
  sandboxStatus('Review the temporary patch. This confirmation expires in 60 seconds.');
});
$('sandboxConfirm').oninput=()=>{$('sandboxTest').disabled=$('sandboxConfirm').value!==sandboxPlan?.session};
click('sandboxTest',async()=>{
  const request={ticket:sandboxPlan.ticket,confirm:$('sandboxConfirm').value};
  clearSandbox();const stamp=sandboxEpoch;
  sandboxStatus('Submitting once. Check the controller before retrying if the response is interrupted.');
  await api('sandbox/test',request);
  if(stamp===sandboxEpoch)sandboxStatus('Test queued. Select Check controller to verify results and restoration before leaving the lab.');
});

readiness();
