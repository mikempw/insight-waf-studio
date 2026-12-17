const columns=['seq','time','actor','role','op','status','request','policy','targets','devices','verdict','records','restored','change','previous'];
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
