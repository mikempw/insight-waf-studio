const blockers={
  disabled:'Enable guided replay and sandbox.provisioning on the controller. Review the source topology and confirm that the VE is stateless.',
  review:'Check the cleanup rehearsal, egress review, review expiration and writable recovery directory.',
  config:'Check the registered management targets, distinct IPs, object names, listener ports and simulator selection.',
  device:'Verify management access, VE hostname, the distinct source management IP and the original virtual server.',
  capacity:'Check that the VE is standalone and active, ASM is provisioned and CPU and memory are below the approved ceilings.',
  parity:'Verify that the source and VE have matching TMOS versions, builds and ASM signature inventories.',
  network:'Verify the replay VLAN, private VLAN without interfaces, local self IP, evidence address and subnet.',
  tls:'Check the six registered certificate, key and CA files on the VE. Use their full /Common paths.',
  conflict:'Check for existing listeners, name or address conflicts, policy attachments, configuration drift or a mismatched ownership record. Resolve these on the dedicated VE before retrying.'
};
export function provision({$,el,api,secured}){
  const dialog=$('veSetup'),note=$('veNote'),box=$('vePlan'),confirm=$('veConfirm'),apply=$('veApply'),refresh=$('veRefresh');
  let generation=0,timer,plan;
  function reset(){
    generation++;clearTimeout(timer);plan=null;box.replaceChildren();
    confirm.value='';apply.hidden=apply.disabled=$('veApproval').hidden=true;
    refresh.disabled=true;note.className='';note.textContent='';
  }
  function clear(){reset();dialog.close()}
  function fail(message){note.className='bad';note.textContent=message;refresh.disabled=false}
  function render(r,previous){
    refresh.disabled=false;
    if(r.state==='blocked')return fail('Setup blocked. '+blockers[r.code]);
    const ready=r.state==='ready',recover=r.state==='recover';
    note.textContent=ready?'Sandbox verified. Continue to Capture from BIG-IP and check readiness before recording traffic.':
      recover?'Setup was interrupted. Only verified objects from the incomplete setup will be removed. Check again afterward.':
      'Review the lab configuration. The controller will create these objects on the registered VE. This leaves the source unchanged and starts no capture.';
    if(previous==='create'&&!ready)fail('Setup did not finish. '+(recover?note.textContent:'No managed objects remain. Check the controller configuration and VE permissions before retrying.'));
    if(previous==='recover'&&!recover&&!ready)note.textContent='Cleanup verified. '+note.textContent;
    if(previous==='recover'&&recover)fail('Cleanup remains incomplete. Review VE access and ownership before retrying.');
    const summary=el('div');summary.className='veSummary';
    for(const [label,value] of [['Sandbox VE',r.hostname],['Replay VIP',r.vip],['Simulator',r.simulator]]){
      const item=el('div');item.append(el('small',label),el('strong',value));summary.append(item);
    }
    const list=el('details'),rows=el('div');
    const items=r.objects.filter(o=>!recover||o.exists);
    list.append(el('summary',(ready?'Verified objects':recover?'Remove incomplete objects':'Objects to create')+' · '+items.length),rows);
    for(const o of items){
      const row=el('div');row.append(el('span',o.type),el('code',o.name));rows.append(row);
    }
    box.append(summary,list);
    if(r.previewOnly){
      note.textContent='Preview only. Live sandbox creation is disabled pending recovery qualification.';
      return;
    }
    if(ready)return;
    plan=r;
    $('vePrompt').textContent='Type '+r.hostname+' to '+(recover?'remove the incomplete setup':'create the replay configuration');
    apply.textContent=recover?'Clean up sandbox':'Create sandbox';
    apply.hidden=$('veApproval').hidden=false;
    timer=setTimeout(()=>{plan=null;apply.disabled=true;fail('Confirmation expired. Check again to review a fresh plan.')},120000);
  }
  async function check(previous){
    reset();const id=generation;
    note.textContent=previous?'Verifying the result on the VE…':'Checking the registered VE, network, TLS files and existing objects…';
    try{
      const r=await api('sandbox/ve-preview');
      if(id===generation)render(r,previous);
    }catch(e){if(id===generation)fail(e.message)}
  }
  async function poll(id,previous){
    try{
      const status=await api('sandbox/ve-status');
      if(id!==generation)return;
      if(status.busy){
        const message={ve_recheck:'Rechecking the approved plan',ve_cleanup:'Verifying ownership and removing incomplete objects',ve_verify:'Checking the finished configuration'};
        const step=status.phase?.startsWith('ve_create_')?'Creating object '+status.phase.slice(10)+' of 12':message[status.phase];
        if(step)note.textContent=step+'… You can close this window and check back later.';
        timer=setTimeout(()=>poll(id,previous),1500);
      }else await check(previous);
    }catch(e){if(id===generation)fail('Setup status unknown. Check again before retrying. '+e.message)}
  }
  apply.onclick=async()=>{
    if(!plan||plan.hostname!==confirm.value)return;
    const previous=plan.state,body={ticket:plan.ticket,confirm:confirm.value};
    reset();const id=generation;
    note.textContent=(previous==='create'?'Creating and checking the replay configuration.':'Removing incomplete objects.')+' You can close this window and check back later.';
    try{
      await api('sandbox/ve-apply',body);
      if(id===generation)await poll(id,previous);
    }catch(e){if(id===generation)fail(e.message+' Check the VE before retrying.')}
  };
  confirm.oninput=()=>{apply.disabled=!plan||confirm.value!==plan.hostname};
  refresh.onclick=()=>check();
  $('veClose').onclick=clear;dialog.oncancel=reset;
  $('veTest').onclick=$('veStart').onclick=()=>secured(()=>{dialog.showModal();return check()});
  return {clear};
}
