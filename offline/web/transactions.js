const undo=$('rollback'),manual=$('manual');
const configPlaceholder=editor.placeholder;
function setupTransaction(active){
 $('transaction').setAttribute('aria-pressed',active);
 $('trusted').hidden=active;
 $('verify').textContent=active?'Verify transaction →':'Verify offline →';
 $('inputNote').textContent=active?'Simulation only. Nothing is applied.':'Use configuration stanzas.';
 editor.placeholder=active?'create ltm pool /Common/green monitor tcp\nmodify ltm virtual /Common/shop pool /Common/green':configPlaceholder;
 editor.setAttribute('aria-label',active?'Forward tmsh commands':'Proposed configuration');
 if(active){
  $('hint').textContent='Paste one batch of create, modify or delete commands. Use new lines or semicolons. Short names resolve in /Common.';
  if(!['batch','failure','impact','collision','sni','gateway','traffic','flow','suite','map','risk'].includes($('demoType').value))$('demoType').value='batch'
 }else if(['batch','failure','impact','collision','sni','gateway','traffic','flow','suite','map','risk'].includes($('demoType').value))$('demoType').value='shop';
}
function clearUndo(){
 undo.value='';manual.checked=false;$('undoBox').hidden=true;
}
function selectLine(area,line){
 const lines=area.value.split('\n'),index=Math.min(line,lines.length)-1;
 if(index<0)return;
 const start=lines.slice(0,index).reduce((n,l)=>n+l.length+1,0);
 area.focus();area.setSelectionRange(start,start+lines[index].length);
 area.scrollTop=Math.max(0,(index-2)*parseFloat(getComputedStyle(area).lineHeight));
}
function showBatch(out,r){
 const auto=r.rollback,back=r.manual_rollback;
 const titles={PASS:'Passed',FAIL:'Failed',REVIEW:'Review',NOT_RUN:'Not run',ERROR:'Invalid input'};
 const box=el('div','');box.className='txResults';
 function metric(label,status,ok){
   const row=el('div','');row.className='metric';row.append(el('span',label));
   const val=el('b',status==='PASS'?ok:titles[status]);val.dataset.state=status;row.append(val);box.append(row);
 }
 metric('Forward checks',r.forward_status,r.staged_count+' staged');
 metric('In-memory undo',auto.status,'Baseline restored');
 if(back.status!=='NOT_REQUESTED')metric('Your rollback',back.status,'Baseline restored');
 out.append(box);
 if(back.residual_objects?.length){
   out.append(el('h3','Still different after your rollback'));
   for(const key of back.residual_objects.slice(0,50))out.append(el('div',key));
   if(back.residual_objects.length>50)out.append(el('small','Export JSON for all residual objects.'));
 }
 out.append(el('small','Changes below show the staged model before undo. Your files are unchanged.'));
}
function showSteps(out,title,steps,area,open=false){
 if(!steps?.length)return;
 const d=el('details','');d.open=open;d.append(el('summary',title+' · '+steps.length));
 for(const s of steps.slice(0,150)){
   const row=el('div','');row.className='txStep';row.dataset.state=s.status||'UNDO';
   const jump=el('button',s.line?'Line '+s.line:'Step '+s.undo_step);jump.className='link';
   if(s.line)jump.onclick=()=>selectLine(area,s.line);
   row.append(s.line?jump:el('small','Undo '+s.undo_step),el('code',s.action+' '+s.object),el('b',s.status||'UNDONE'));d.append(row)
 }
 if(steps.length>150)d.append(el('small','Showing 150 steps. Export JSON for the full trace.'));
 out.append(d)
}
$('transaction').onclick=()=>choose(7);
manual.onchange=()=>{$('undoBox').hidden=!manual.checked;resetResult()};
undo.oninput=()=>{revision++;resetResult()};
$('undoFile').onchange=e=>loadFile(e.target,false,undo);

function showPlan(out,r){
 const plan=r.generated_rollback;
 if(r.status==='PASS'&&r.rollback_gate?.source==='supplied'&&r.rollback_gate?.verified){
  const selected=undo.value;
  const saveOwn=el('button','Save verified rollback.tmsh');saveOwn.id='downloadPlan';saveOwn.onclick=()=>save('rollback.tmsh',selected);out.append(saveOwn)
 }
 if(!plan||plan.status==='NOT_RUN')return;
 const panel=el('div','');panel.className='rollbackPlan';panel.id='generatedPlan';
 if(plan.status!=='PASS'){
   panel.dataset.state=plan.status;
   panel.append(el('strong',plan.status==='NO_CHANGES'?'No rollback needed':'Rollback script unavailable'),el('p',plan.reason));
   out.append(panel);return
 }
 const title=el('div','');title.className='row';const badge=el('small','Replay passed');badge.className='replayBadge';
 title.append(el('strong','Generated rollback'),badge);panel.append(title);
 panel.append(el('p',plan.command_count+(plan.command_count===1?' command restored':' commands restored')+' the original model in a separate replay.'));
 const preview=el('details','');preview.id='planPreview';
 preview.append(el('summary','Review commands'),el('pre',plan.script),el('small','Offline simulation only. Check device state and native syntax before use. Replacing a list can discard intervening changes.'));
 const controls=el('div','');controls.className='controls';
 const load=el('button','Load into editor');load.id='loadPlan';
 load.onclick=()=>{
  if(undo.value.trim()&&undo.value.trim()!==plan.script.trim()&&!confirm('Replace your rollback commands with the generated script?'))return;
  manual.checked=true;$('undoBox').hidden=false;undo.value=plan.script;undo.oninput();undo.focus()
 };
 controls.append(load);
 if(r.status==='PASS'&&r.rollback_gate?.source==='generated'){
  const download=el('button','Save rollback.tmsh');download.id='downloadPlan';download.onclick=()=>save('rollback.tmsh',plan.script);
  controls.prepend(download);
 }else if(r.status!=='PASS')panel.append(el('small','Resolve the combined verdict before saving a rollback file.'));
 panel.append(preview,controls);out.append(panel)
}
function showImpact(out,r){
 const impact=r.virtual_impact;
 if(!impact?.count)return;
 const panel=el('section','');panel.id='virtualImpact';
 const title=el('div','');title.className='row';const stats=el('small',impact.direct+' direct · '+impact.indirect+' indirect');
 title.append(el('strong','Virtual server impact · '+impact.count),stats);
 panel.append(title);
 const body=el('div','');const filter=el('input','');filter.id='impactSearch';filter.type='search';filter.placeholder='Filter by virtual, address, pool or dependency';filter.setAttribute('aria-label','Filter virtual servers');
 if(impact.servers.length>1)panel.append(filter);
 const pager=el('div','');pager.className='row impactPager';
 let page=0;
 const perPage=5;
 function render(){
  body.replaceChildren();pager.replaceChildren();
  const needle=filter.value.trim().toLowerCase();
  const hits=impact.servers.filter(s=>[s.object,s.before?.destination,s.after?.destination,s.before?.pool,s.after?.pool,...(s.before?.path||[]),...(s.after?.path||[])].join(' ').toLowerCase().includes(needle));
  if(!hits.length)body.append(el('p','No matching virtual servers.'));
  for(const s of hits.slice(page*perPage,(page+1)*perPage)){
   const item=el('article','');item.className='impactItem';
   const head=el('div','');head.className='row';
   const tag=el('small',({create:'Created',update:'Edited',delete:'Deleted',dependent:'Dependent'})[s.action]);tag.className='pill';
   head.append(el('code',s.object.replace(/^ltm virtual /,'')),tag);item.append(head);
   function value(side,k){return !side?'Absent':side[k]||'Unset'}
   for(const [k,label] of [['destination','Destination'],['pool','Default pool']]){
    const line=el('div','');line.className='impactRoute';const a=value(s.before,k),b=value(s.after,k);
    line.append(el('small',label),el('code',a===b?a:a+' → '+b));item.append(line)
   }
   function route(label,v){
    if(!v||v.path.length<2)return;
    const line=el('div','');line.className='impactPath';
    line.append(el('small',label));if(v.path_truncated)line.append(el('span','…'));
    for(const key of v.path){
     if(line.children.length>1)line.append(el('span','→'));
     line.append(el('code',key.replace(/^ltm /,'')))
    }
    item.append(line)
   }
   if(JSON.stringify(s.before?.path)===JSON.stringify(s.after?.path))route('Via',s.after);
   else{route('Before',s.before);route('After',s.after)}
   body.append(item)
  }
  if(hits.length>perPage){
   const prev=el('button','Previous'),next=el('button','Next');
   prev.disabled=page===0;next.disabled=(page+1)*perPage>=hits.length;
   prev.onclick=()=>{page--;render()};next.onclick=()=>{page++;render()};
   pager.append(prev,el('small','Page '+(page+1)+' of '+Math.ceil(hits.length/perPage)),next)
  }
 }
 filter.oninput=()=>{page=0;render()};render();
 panel.append(body,pager,el('small','One modeled dependency path per state. Traffic impact is untested.'+(impact.truncated?' Showing the first 2,000 servers.':'')));
 out.append(panel)
}

function showSSL(out,r){
 const profiles=r.ssl_profiles;
 if(!profiles?.length)return;
 const group=el('details','');group.id='sslSummary';group.open=profiles.length<=4;
 group.append(el('summary','Effective SSL settings · '+profiles.length+(profiles.length===500?' shown':'')));
 group.append(el('small','Selected fields from the loaded profile chain. Unspecified flags are modeled as off. Built-in settings can vary by device.'));
 const labels={sni_default:'SNI default',sni_required:'Require SNI',proxy_ssl:'Proxy SSL',proxy_passthrough:'Proxy passthrough'};
 for(const p of profiles.slice(0,50)){
   const card=el('article','');card.className='sslItem';
   const head=el('div','');head.className='row';
   const path=p.object.split(' ').pop();
   head.append(el('code',path),el('small',p.object.includes(' client-ssl ')?'Client SSL':'Server SSL'));
   card.append(head);
   if(!p.resolved)card.append(el('b','Incomplete parent chain'));
   for(const [k,label] of Object.entries(labels)){
     const src=p.origins[k];
     if(!src&&k!=='sni_default'&&k!=='sni_required')continue;
     const row=el('div','');row.className='sslFlag';
     const state=el('b',src||p.resolved?(p[k]?'On':'Off'):'Unknown');
     state.dataset.on=String(p[k]);
     row.append(el('span',label),state,el('small',src?(src===path?'Explicit':'From '+src):(p.resolved?'Assumed':'Unresolved')));
     card.append(row)
   }
   group.append(card)
 }
 if(profiles.length>50)group.append(el('small','Showing 50 profiles. JSON includes up to 500.'));
 out.append(group)
}
