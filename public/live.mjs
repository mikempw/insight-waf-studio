// This view never receives request data, device credentials or controller tokens.
const digest=async text=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text))),
  b=>b.toString(16).padStart(2,'0')).join('');
const issues={
  no_expected_block_cases:'No captured requests were blocked. Blocking coverage is unproven.',
  capture_gaps:'Some requests could not be retained.',
  coverage_missing:'Required cases are missing.',
  configuration_drift:'The sandbox configuration changed.',
  behavior_or_security_regression:'The draft changed an observed outcome.',
  missing_evidence_or_transport_failure:'Evidence was missing or a replay request failed.',
  baseline_or_replay_operation_failed:'The baseline did not reproduce traffic or a device operation failed. Inspect the lab before retrying.',
  sandbox_restore_required:'Restore the sandbox manually before continuing.'
};
export function liveReplay({$,el,work,api,secured,download}){
  const panel=$('liveReplay'),body=$('liveBody'),note=$('liveNote');
  let timer,epoch=0,result=null,active=false,original='',raw='',hash='';
  const request=(op,extra={})=>api('sandbox/guided-'+op,{original,...extra});
  const sync=()=>panel.dispatchEvent(new Event('replaychange'));
  const node=(tag,text,cls='')=>{const n=el(tag,text);n.className=cls;return n};
  const tell=(text,bad=false)=>{note.textContent=text;note.className=bad?'bad':''};
  const actions=(...items)=>{const row=node('div','','actions');row.append(...items);body.append(row)};
  function button(text,fn,primary=false){
    const b=node('button',text,primary?'primary':'');b.type='button';
    b.onclick=()=>execute(fn);return b;
  }
  function field(parent,title,input){
    const label=el('label',title);label.append(input);parent.append(label);return input;
  }
  function stop(){epoch++;clearTimeout(timer)}
  function leave(){stop();panel.hidden=true;body.replaceChildren();tell('')}
  function clear(){leave();active=false;result=null;original=raw=hash='';sync()}
  async function execute(fn){
    stop();const id=epoch;
    panel.inert=true;panel.setAttribute('aria-busy','true');
    try{await fn(id)}
    catch(e){
      if(id===epoch){
        tell(e.message,true);
        body.replaceChildren();actions(button('Refresh status',read));
      }
    }finally{if(id===epoch){panel.inert=false;panel.removeAttribute('aria-busy')}}
  }
  async function connect(id){
    const pair=work.pair(),p={...work.state().doc.policy};delete p.fullPath;
    const hashes=await Promise.all([digest(pair[0]),digest(JSON.stringify({policy:p},null,2)+'\n')]);
    if(id!==epoch)return;
    [original,hash]=hashes;raw=pair[1];await read(id);
  }
  function enter(show){
    leave();if(!show)return;
    panel.hidden=false;panel.inert=false;panel.removeAttribute('aria-busy');
    tell('Use a connected JSON policy and an isolated VE. Review the scope before making any device changes.');
    actions(button(active?'Resume BIG-IP replay':'Capture from BIG-IP',()=>secured(()=>execute(connect)),true));
    if(result)actions(button('Show last comparison',()=>renderReport(result)));
  }
  async function submit(id,op,data){
    tell('Submitting once. Checking the controller…');
    await request(op,data);
    if(id!==epoch)return;
    if(op==='start'){result=null;active=true;sync()}
    await read(id,op);
  }
  function confirmAction(title,match,label,fn,other){
    const input=field(body,title,el('input'));input.autocomplete='off';input.spellcheck=false;
    const go=button(label,id=>fn(id,input.value),true);go.disabled=true;
    input.oninput=()=>{go.disabled=input.value!==match};
    actions(go,...(other?[other]:[]));
  }
  function configure(s){
    tell('1 of 3 · Choose traffic on '+s.source+' for '+s.ve+' '+s.sandbox+'.');
    const select=field(body,'Approved host and exact path',el('select'));
    for(const route of s.routes)select.add(new Option(route.replace('|','  ·  '),route));
    const grid=node('div','','liveLimits');body.append(grid);
    function number(title,min,max,value){
      const input=field(grid,title,el('input'));
      Object.assign(input,{type:'number',min,max,value,required:true});return input;
    }
    const seconds=number('Seconds',5,300,30),limit=number('Request limit',1,2000,50),sample=number('Sample % (max '+s.sample+')',1,s.sample,1);
    body.append(el('p','Use only approved, stateless HTTP traffic without secrets. Request and response bodies can contain personal data. Traffic stays in the controller’s encrypted memory for up to 15 minutes, subject to cleanup time.'));
    actions(button('Review capture',async id=>{
      if(![seconds,limit,sample].every(n=>n.reportValidity()))return;
      const data={route:select.value,capture_seconds:+seconds.value,max_records:+limit.value,sample_percent:+sample.value,raw};
      const r=await request('review',data);
      if(id!==epoch)return;
      body.replaceChildren();tell('1 of 3 · Confirm the temporary source changes within two minutes.');
      body.append(el('h3',r.name+'  ·  '+data.route.replace('|',' ')),
        el('p',data.sample_percent+'% sample · '+data.capture_seconds+' seconds · up to '+data.max_records+' retained requests'),
        el('p','Studio will copy the attached policy to '+r.ve+' '+r.sandbox+' and install an expiring capture iRule and temporary forwarding objects on the source. The source policy stays unchanged.'),
        el('p','Draft SHA-256 · '+r.hash));
      confirmAction('Type '+r.source+' to authorize capture',r.source,'Start capture',
        (id,confirm)=>submit(id,'start',{...data,ticket:r.ticket,confirm}),button('Edit limits',read));
    },true));
  }
  function renderReport(s){
    body.replaceChildren();
    const changed=s.cases.filter(c=>c.candidate.decision!=='unknown'&&c.baseline.decision!=='unknown'&&c.baseline.decision!==c.candidate.decision);
    tell('3 of 3 · '+s.verdict+' · '+s.records+' requests · '+changed.length+' changed decisions',s.verdict==='FAIL');
    body.append(el('p','Source cleanup '+(s.cleanup?'verified':'unverified')+' · Sandbox baseline '+(s.restored?'restored':'unverified')+' · '+s.ve+' · '+s.route));
    for(const code of s.issues)body.append(node('p',issues[code],'warn'));
    const table=el('table'),head=el('tr'),wrap=node('div','','liveTable');
    for(const t of ['Case','Source','Original','Draft','Check'])head.append(el('th',t));
    table.append(head);
    const format=l=>l.decision+' · '+(l.status??'—');
    for(const c of s.cases){
      const tr=el('tr');
      for(const t of [c.id,c.expected,format(c.baseline),format(c.candidate),c.baseline.valid&&c.candidate.valid?'Match':'Review'])tr.append(el('td',t));
      table.append(tr);
    }
    wrap.append(table);body.append(wrap);
    actions(button('Download comparison',()=>download('sandbox-comparison.json',JSON.stringify({
      session:s.session,source:s.source,ve:s.ve,sandbox:s.sandbox,route:s.route,original:s.originalHash,candidate:s.candidateHash,
      verdict:s.verdict,issues:s.issues,cleanup:s.cleanup,restored:s.restored,gaps:s.gaps,cases:s.cases
    },null,2))));
  }
  async function read(id,after=''){
    const s=await request('status');
    if(id!==epoch)return;
    body.replaceChildren();
    active=s.busy||!!s.session;sync();
    if(s.busy){
      const progress={baseline:'Replaying the original policy…',switching:'Verifying and switching to the draft…',
        candidate:'Replaying the draft…',restoring:'Restoring and verifying the sandbox baseline…'};
      tell(s.cancelled?'Cancellation requested. Waiting for restoration and purge…':progress[s.phase]||'Checking policies, device changes or cleanup…');
      if(s.owner&&s.state==='testing'&&!s.cancelled&&s.phase!=='restoring'){
        actions(button('Cancel replay',id=>submit(id,'cancel',{session:s.session})));
      }
    }else if(s.recovery){
      tell('Recovery required. Check the sandbox recovery marker and verify the original attachment before another run.',true);
    }else if(s.idle){
      if(after==='purge'||s.cancelled){
        tell('Traffic purged.'+(result?' The redacted comparison is available in this tab.':''));
        if(result)actions(button('Show last comparison',()=>renderReport(result)));
        actions(button('New capture',read));return;
      }
      if(s.failed)tell('Controller operation failed. Check the attached policy, version, signatures, source export and device permissions.',true);
      else if(!s.connected)tell('Open the attached declarative JSON policy from the configured BIG-IP in step 1. Reconnect if the device session expired.',true);
      else{configure(s);return}
      if(s.failed&&s.connected)actions(button('Review a new capture',()=>configure(s)));
    }else if(!s.session||!s.owner){
      tell('Another session owns the controller. Wait for cleanup or contact the lab operator.');
    }else if(s.state==='capturing'){
      tell('2 of 3 · Capturing '+s.route+' · '+s.records+' retained · '+s.captureLeft+' seconds left · '+s.gaps+' gaps');
      actions(button('Stop and verify cleanup',id=>submit(id,'stop',{session:s.session}),true));
    }else if(!s.cleanup){
      tell('Source cleanup is unverified. Replay is disabled.',true);
      actions(button('Retry cleanup',id=>submit(id,'stop',{session:s.session})));
    }else if(s.ready){
      if(!s.matched||s.candidateHash!==hash)tell('This session belongs to a different policy or draft. Restore the reviewed draft before replay.',true);
      else if(s.reported){result=s;renderReport(s);sync()}
      else if(s.failed||s.gaps||!s.records||s.retention<60){
        tell(s.failed?'Replay failed. Check policy drift, VE access and restoration status.':
          'Cannot replay · '+s.records+' requests · '+s.gaps+' gaps · '+s.retention+' seconds left. Capture again with a narrower scope or a longer window.',true);
      }else{
        tell('2 of 3 · Source cleanup verified · '+s.records+' requests · '+s.retention+' seconds remaining at last check.');
        body.append(el('p','Run the original on '+s.ve+' '+s.sandbox+', switch to the reviewed draft, then restore the original. Both passes use the same captured requests and simulated backends.'));
        const code=s.session.slice(-8);
        confirmAction('Type '+code+' to confirm the sandbox switch',code,'Replay both policies',
          (id,confirm)=>submit(id,'run',{session:s.session,raw,confirm}));
      }
    }else tell('Controller state · '+s.state);
    if(!s.busy&&s.owner&&s.cleanup)actions(button('Purge traffic',id=>{
      if(confirm('Permanently remove the capture and controller report?'))return submit(id,'purge',{session:s.session});
    }));
    if(s.busy||s.state==='capturing'||s.state==='stopping')timer=setTimeout(()=>execute(read),1500);
    else actions(button('Refresh status',read));
  }
  return {enter,leave,clear,active:()=>active,report:()=>result};
}
