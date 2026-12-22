const columns=['seq','time','actor','role','op','status','request','policy','targets','devices','verdict','records','restored','change','previous','scope'];
export function csv(items){
  const cell=v=>{
    let value=String(v??'');
    if(/^[=+\-@\t\r\n]/.test(value))value="'"+value;
    return '"'+value.replaceAll('"','""')+'"';
  };
  return [columns.join(','),...items.map(row=>columns.map(k=>cell(row[k])).join(','))].join('\r\n')+'\r\n';
}
export function reports({$,el,api,download}){
  const dialog=$('reports'),note=$('auditNote'),rows=$('auditRows'),counts=$('auditCounts');
  let epoch=0,report,history=[];
  function reset(){
    epoch++;report=null;counts.replaceChildren();rows.replaceChildren();note.textContent='';
    for(const k of ['auditNext','auditBack','auditJson','auditCsv'])$(k).disabled=true;
  }
  function clear(){
    reset();dialog.close();history=[];$('auditActor').value='';$('auditStatus').value='';$('auditDays').value='7';
  }
  async function load(cursors=[]){
    reset();const id=epoch;
    note.textContent='Checking audit integrity…';
    try{
      const r=await api('audit/report',{days:Number($('auditDays').value),actor:$('auditActor').value.trim(),status:$('auditStatus').value,before:cursors.at(-1)});
      if(epoch!==id)return;
      report=r;history=cursors;
      note.textContent='Integrity verified through event '+r.head.sequence+' · '+r.items.length+' rows on this page · UTC';
      for(const [key,value] of [['Events',r.total],['Denied',r.counts.denied],['Failed or partial',r.counts.failed+r.counts.partial],['Queued',r.counts.queued]]){
        const card=el('div');card.append(el('small',key),el('strong',value));counts.append(card);
      }
      for(const row of r.items){
        const tr=el('tr');
        const detail=el('details');detail.append(el('summary',row.op),el('p','Request '+row.request));
        if(row.scope)detail.append(el('p','Rehearsal scope '+row.scope));
        if(row.previous)detail.append(el('p',row.change+' · Previous SHA-256 '+row.previous));
        if(row.policy)detail.append(el('p','Policy SHA-256 '+row.policy));
        if(row.targets)detail.append(el('p',row.targets+' targets attempted · '+row.devices.join(', ')));
        if(row.verdict)detail.append(el('p',row.verdict+' · '+row.records+' requests · '+(row.restored?'Restored':'Check restoration')));
        const cell=el('td');cell.append(detail);
        const user=el('td',row.actor);user.append(el('div',row.role));
        const status=el('td',row.status);
        if(['partial','failed','denied'].includes(row.status))status.className='bad';
        tr.append(el('td',String(row.seq)),el('td',row.time.slice(0,19).replace('T',' ')),user,cell,status);rows.append(tr);
      }
      $('auditJson').disabled=false;$('auditCsv').disabled=!r.items.length;
      $('auditNext').disabled=!r.next;$('auditBack').disabled=!history.length;
    }catch(e){if(epoch===id)note.textContent=e.message}
  }
  $('openReports').onclick=()=>{dialog.showModal();load()};
  $('auditFilter').onclick=()=>load();
  for(const key of ['auditDays','auditStatus','auditActor'])$(key).oninput=()=>{reset();note.textContent='Apply filters to update the report.'};
  $('auditNext').onclick=()=>load([...history,report.next]);
  $('auditBack').onclick=()=>load(history.slice(0,-1));
  $('auditClose').onclick=clear;dialog.oncancel=clear;
  $('auditJson').onclick=()=>download('studio-audit-'+report.head.sequence+'.json',JSON.stringify(report,null,2));
  $('auditCsv').onclick=()=>download('studio-audit-'+report.head.sequence+'.csv',csv(report.items),'text/csv');
  return {clear};
}

export function rehearsalReviews({$,el,api,authMode}){
 const open=$('openRehearsals'),dialog=$('rehearsalInbox'),list=$('rehearsalItems');
 const status=$('rehearsalStatus'),refresh=$('refreshRehearsals');
 let identity,epoch=0,timer;
 function reset(){
  ++epoch;clearInterval(timer);list.replaceChildren();status.textContent='';
  status.className='';refresh.disabled=false;
 }
 function clear(){
  reset();identity=null;open.hidden=true;dialog.close();
 }
 function identify(actor){
  if(actor?.mode!==authMode||!['named','proxy'].includes(authMode)||!['operator','admin'].includes(actor?.role)){
   clear();return;
  }
  if(identity?.user!==actor.user||identity?.role!==actor.role)clear();
  identity=actor;open.hidden=false;
 }
 async function load(message=''){
  if(!identity||!dialog.open)return;
  reset();
  const id=epoch;
  refresh.disabled=true;status.textContent='Checking current requests...';
  try{
   const response=await api('rehearsal/inbox',{});
   if(id!==epoch||!dialog.open)return;
   if(response?.deploymentEnabled!==false||!Array.isArray(response.items))throw Error();
   const rows=response.items,checks=[];
   for(const {plan,decision,expires,scope,canReview} of rows){
    const fields=[['Scope',scope],['Proposal',plan.proposal],['Inverse',plan.inverse],['Baseline',plan.baseline],
     ['Expected result',plan.expected],['Original profile',plan.profile],['Expected profile',plan.postProfile],
     ['Probe plan',plan.servicePlan],['MCP adapter',plan.adapter]];
    if(!fields.every(([,h])=>typeof h==='string'&&/^[a-f0-9]{64}$/.test(h))||!Number.isSafeInteger(expires))throw Error();
    const card=el('details'),title=el('summary'),tag=el('span',decision);
    title.append(el('strong',plan.target+' / '+plan.requestId),tag);
    card.append(title,el('p',plan.operation+' / '+plan.ha+' / TMOS '+plan.version+' build '+plan.build+' / '+plan.probeCount+' probes'),
     el('p','Requested by '+plan.author+' / Expires '+new Date(expires).toISOString()));
    const hashes=el('dl');
    for(const [name,value] of fields)hashes.append(el('dt',name),el('dd',value));
    card.append(el('strong','SHA-256 fingerprints'),hashes);
    if(decision==='PENDING'&&canReview===true&&identity.role==='admin'&&identity.user.toLowerCase()!==plan.author.toLowerCase()){
     const label=el('label','Enter the scope fingerprint from the independent review record');
     const input=el('input');input.autocomplete='off';input.spellcheck=false;input.maxLength=64;
     label.append(input);
     const confirm=el('label'),box=el('input');box.type='checkbox';
     confirm.append(box,' I checked the exact proposal, rollback, target profiles, probes and adapter against these fingerprints.');
     const actions=el('div'),reject=el('button','Reject'),approve=el('button','Approve rehearsal');
     actions.className='actions';approve.className='primary';
     actions.append(reject,approve);card.append(label,confirm,actions);
     function update(){
      reject.disabled=Date.now()>=expires;
      approve.disabled=reject.disabled||!box.checked||input.value!==scope;
      if(reject.disabled)tag.textContent='EXPIRED';
     }
     checks.push(update);box.onchange=input.oninput=update;update();
     async function decide(op){
      update();
      if(id!==epoch||!dialog.open||(op==='approve'?approve:reject).disabled)return;
      reset();const generation=epoch;
      refresh.disabled=true;status.textContent='Recording decision...';
      try{
       const r=await api('rehearsal/'+op,{scope});
       if(generation!==epoch||!dialog.open)return;
       if(r.scope!==scope||r.deploymentEnabled!==false||r.decision!==(op==='approve'?'APPROVED':'REJECTED'))throw Error();
       await load(op==='approve'?'Rehearsal approved. ':'Rehearsal rejected. ');
      }catch{
       if(generation===epoch){refresh.disabled=false;status.className='bad';status.textContent='Decision unconfirmed. Refresh the inbox and check the audit before retrying.'}
      }
     }
     reject.onclick=()=>decide('reject');approve.onclick=()=>decide('approve');
    }else if(decision==='PENDING')card.append(el('p','A different administrator must review this request.'));
    list.append(card);
   }
   if(checks.length)timer=setInterval(()=>checks.forEach(fn=>fn()),1000);
   status.textContent=message+(rows.length?rows.length+(rows.length===1?' current request':' current requests'):'No current requests.');
  }catch{
   if(id===epoch){list.replaceChildren();status.textContent='Inbox unavailable. Refresh after checking your session.';status.className='bad'}
  }finally{if(id===epoch)refresh.disabled=false}
 }
 open.onclick=()=>{if(identity){dialog.showModal();load()}};
 refresh.onclick=()=>load();
 $('closeRehearsals').onclick=()=>dialog.close();
 dialog.onclose=()=>{if(!dialog.open)reset()};
 return {identify,clear};
}
