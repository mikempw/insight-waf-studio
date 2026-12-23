// This view never receives request data, device credentials or controller tokens.
import {categories,signals,violationDelta,classifyLive,summarize,showSummary} from './comparison.mjs';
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
const gates={
  rules:['Existing iRules','Review the exact source rule list and remove conflicting collectors before capture.'],
  ha:['HA and ConfigSync','Use a standalone VE and an active source. For manual HA verify both peers, group membership, traffic group, peer credentials and In Sync.'],
  load:['BIG-IP CPU and memory','Check device statistics and wait for both devices to fall below their limits.'],
  policy:['Active policy and association','Reopen the active, unmodified policy. Check for shared or unexpected VE attachments.'],
  parity:['Build and signatures','Match TMOS builds and installed signature definitions. Verify inventory permissions.'],
  network:['Private forwarding network','Verify the local-only VLAN, self IP and encryptor virtual address.'],
  isolation:['VE destination, mTLS and pool','Verify the pinned virtual, reviewed rules, TLS profiles and simulator-only pool.'],
  privacy:['Public route approval','Choose an approved nonsensitive route. Sensitive and encoded paths are excluded.'],
  controller:['Controller memory and swap','Verify locked memory, free memory and disabled swap on the controller.'],
  capacity:['Export and storage budgets','Check throughput counters and the approved peak. Reduce the request limit or sample rate.'],
  recovery:['Cleanup and recovery state','Inspect outstanding objects and recovery files. Verify controller storage and management permissions.'],
  review:['Operator attestations','Renew the cleanup rehearsal and network isolation approvals in the controller configuration.']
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
  $('checkRecovery').onclick=()=>secured(()=>{
    leave();$('welcome').append(panel);panel.hidden=false;
    original=raw=hash='';execute(read);
  });
  function enter(show){
    leave();$('localReplay').before(panel);if(!show)return;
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
  function displayChecks(r){
    const a=r.assessment;
    if(!a||!a.checks)throw Error('Readiness unavailable. Verify the Studio and controller versions.');
    const failed=Object.keys(gates).filter(k=>a.checks[k]!==true);
    const ok=!failed.length&&a.ok&&r.ticket;
    tell(ok?'Readiness passed · Confirm the source change within two minutes.':'Capture blocked · Resolve the checks below and run readiness again.',!ok);
    const summary=node('div','','readinessSummary');
    const metric=(label,value)=>{const card=el('div');card.append(el('small',label),el('strong',value));summary.append(card)};
    const load=v=>v?v[0]+'% / '+v[1]+'%':'Unavailable';
    metric('Source CPU / memory',load(a.source));metric('VE CPU / memory',load(a.sandbox));
    if(a.software?.schema){
      metric('TMOS',a.software.version+' · '+a.software.build);
      metric('Source',a.topology==='manual-pair'?'Active / standby':'Standalone');
      body.append(el('p',a.software.schema.length===64?'Validated against schema SHA-256 '+a.software.schema:a.software.schema+' checked. Confirm on the appliance.'));
      if(a.topology==='manual-pair')body.append(el('p','Keep the exclusive window open. Do not sync during capture. Verify both peers after cleanup and reconcile any pending changes separately.'));
    }
    const e=a.estimate;
    metric(e?.connections?'New connections / s':'Requests / s',e?String(e.rps):'Unavailable');
    metric('Estimated export',e?(e.kbps/1000).toFixed(2)+' Mbps':'Unavailable');
    body.append(summary,el('p','Limits · CPU below '+(a.cpu??'—')+'% · Memory below '+(a.memory??'—')+'%'+
      (e?' · '+e.mbps+' Mbps · '+e.records+' requests in memory · Planning rate '+e.peak+'/s':'')));
    const list=node('ul','','readinessChecks');
    for(const [key,[label,detail]] of Object.entries(gates).sort(([x],[y])=>Number(a.checks[x])-Number(a.checks[y]))){
      const pass=a.checks[key]===true,item=node('li','',pass?'passed':'blocked');
      item.append(el('b',pass?'Pass':'Blocked'),el('span',label));
      if(!pass)item.append(el('p',detail));list.append(item);
    }
    body.append(list,el('p','Cleanup permissions and network egress require an operator rehearsal. The automated checks inspect configuration without changing the devices.'));
    return ok;
  }
  function configure(s,prior={}){
    tell('1 of 3 · Choose traffic on '+s.source+' for '+s.ve+' '+s.sandbox+'.');
    const select=field(body,'Approved host and exact path',el('select'));
    for(const route of s.routes)select.add(new Option(route.replace('|','  ·  '),route));
    if(prior.route)select.value=prior.route;
    const grid=node('div','','liveLimits');body.append(grid);
    function number(title,min,max,value){
      const input=field(grid,title,el('input'));
      Object.assign(input,{type:'number',min,max,value,required:true});return input;
    }
    const seconds=number('Seconds',5,300,prior.capture_seconds??30),limit=number('Request limit',1,2000,25),sample=number('Sample % (max '+s.sample+')',0.001,s.sample,prior.sample_percent??1);
    sample.step='0.001';
    body.append(el('p','Use only approved, stateless HTTP traffic without secrets. Request and response bodies can contain personal data. Traffic stays in the controller’s encrypted memory for up to 15 minutes, subject to cleanup time.'));
    actions(button('Check readiness',async id=>{
      if(![seconds,limit,sample].every(n=>n.reportValidity()))return;
      const data={route:select.value,capture_seconds:+seconds.value,max_records:+limit.value,sample_percent:+sample.value,raw};
      tell('Checking the BIG-IPs, controller and traffic rate. No device changes yet…');
      const r=await request('review',data);
      if(id!==epoch)return;
      body.replaceChildren();
      const ok=displayChecks(r),e=r.assessment.estimate;
      if(e?.sample&&e?.limit&&(!ok||e.sample!==data.sample_percent||e.seconds!==data.capture_seconds||e.limit!==data.max_records)){
        body.append(el('p','Suggested limits · '+e.sample+'% · '+e.seconds+' seconds · '+e.limit+' requests'));
        actions(button('Use suggested limits',()=>configure(s,{route:data.route,sample_percent:e.sample,capture_seconds:e.seconds,max_records:e.limit})));
      }
      if(!ok){
        actions(button('Edit limits and recheck',()=>configure(s,data),true),button('Refresh status',read));return;
      }
      body.append(el('h3',r.name+'  ·  '+data.route.replace('|',' ')),
        el('p',data.sample_percent+'% sample · '+data.capture_seconds+' seconds · up to '+data.max_records+' retained requests'),
        el('p','Studio will copy the attached policy to '+r.ve+' '+r.sandbox+' and install an expiring capture iRule and temporary forwarding objects on the source. The source policy stays unchanged.'),
        el('p','Draft SHA-256 · '+r.hash));
      if(r.previewOnly){
        tell('Readiness checked. Live capture is disabled pending recovery qualification.');
        actions(button('Refresh status',read));return;
      }
      confirmAction('Type '+r.source+' to authorize capture',r.source,'Start capture',
        (id,confirm)=>submit(id,'start',{...data,ticket:r.ticket,confirm}),button('Edit limits',()=>configure(s,data)));
    },true));
  }
  function renderReport(s){
    body.replaceChildren();
    const changed=s.cases.filter(c=>c.candidate.decision!=='unknown'&&c.baseline.decision!=='unknown'&&c.baseline.decision!==c.candidate.decision);
    tell('3 of 3 · '+s.verdict+' · '+s.records+' requests · '+changed.length+' changed decisions',s.verdict==='FAIL');
    body.append(el('p','Source cleanup '+(s.cleanup?'verified':'unverified')+' · Sandbox baseline '+(s.restored?'restored':'unverified')+' · '+s.ve+' · '+s.route));
    for(const code of s.issues)body.append(node('p',issues[code],'warn'));
    const cases=s.cases.map(c=>{
      const category=classifyLive(c);
      const lane=category==='baseline'?c.baseline:c.candidate;
      const violations=violationDelta(c.baseline,c.candidate);
      const reasons=[...(lane.signals||[])];
      if(violations){
        for(const code of violations.added)reasons.push('Added '+code);
        for(const code of violations.removed)reasons.push('Removed '+code);
      }
      return {...c,category,violations,signals:reasons};
    });
    const groups=summarize(cases);
    const summary=el('div');body.append(summary);
    const select=field(body,'Filter by outcome',el('select'));
    showSummary(el,summary,select,groups);
    const covered=cases.filter(c=>c.violations).length;
    summary.append(el('p','Violation names available for both runs in '+covered+' of '+cases.length+' cases.'+
      (covered<cases.length?' Missing lists are excluded from violation comparisons.':'')+
      ' A changed violation can occur without a changed decision.'));
    const table=el('table'),head=el('tr'),wrap=node('div','','liveTable'),rows=el('tbody');
    for(const t of ['Case','Source','Original','Draft','Outcome'])head.append(el('th',t));
    table.append(head,rows);
    const format=l=>l.decision+' · '+(l.status??'—');
    const render=()=>{
      rows.replaceChildren();
      for(const c of cases){
        if(select.value!=='all'&&select.value!=='group-'+c.category)continue;
        const tr=el('tr'),detail=el('td',categories[c.category][0]);
        if(c.signals.length)detail.append(el('div',c.signals.map(k=>signals[k]||k).join(' · ')));
        for(const t of [c.id,c.expected,format(c.baseline),format(c.candidate)])tr.append(el('td',t));
        tr.append(detail);rows.append(tr);
      }
    };
    select.onchange=render;render();
    wrap.append(table);body.append(wrap);
    actions(button('Download comparison',()=>download('sandbox-comparison.json',JSON.stringify({
      session:s.session,source:s.source,ve:s.ve,sandbox:s.sandbox,route:s.route,original:s.originalHash,candidate:s.candidateHash,
      verdict:s.verdict,issues:s.issues,cleanup:s.cleanup,restored:s.restored,gaps:s.gaps,groups,cases
    },null,2))));
  }
  async function read(id,after=''){
    const s=await request('status');
    if(id!==epoch)return;
    body.replaceChildren();
    active=s.busy||!!s.session||s.sourceJournal;sync();
    const emergency=()=>button('Emergency stop and purge',id=>submit(id,'emergency',{session:s.session}),true);
    if(s.pending||s.owner&&['capturing','testing','setting_up'].includes(s.state)&&!s.cancelled)actions(emergency());
    if(s.sourceJournal&&s.idle&&!s.busy){
      tell('A previous capture was interrupted. Verify source cleanup before starting a new session.',true);
      confirmAction('Type '+s.source+' to retry removal of owned objects',s.source,'Recover source', (id,confirm)=>submit(id,'recover',{confirm}));
      actions(button('Refresh status',read));return;
    }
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
        const cause=s.reason==='export_limit'?'Safety stop · The collector exceeded the bandwidth limit. ':s.reason==='safety_limit'?'Safety stop · Load, isolation or health verification failed. ':s.reason==='emergency'?'Emergency stop · ':'';
        tell(cause+'Traffic purged.'+(result?' The redacted comparison is available in this tab.':''),!!cause);
        if(result)actions(button('Show last comparison',()=>renderReport(result)));
        if(s.connected)actions(button('New capture',()=>configure(s)));return;
      }
      if(!original&&!s.failed){tell('Controller idle. No pending source journal or sandbox recovery marker.');actions(button('Refresh status',read));return}
      if(s.failed)tell('Controller operation failed. Recheck readiness for changes in the policy, device health, signatures or permissions.',true);
      else if(!s.connected)tell('Open the attached declarative JSON policy from the configured BIG-IP in step 1. Reconnect if the device session expired.',true);
      else{configure(s);return}
      if(s.failed&&s.connected)actions(button('Review a new capture',()=>configure(s)));
    }else if(!s.session||!s.owner){
      tell('Another session owns the controller. Wait for cleanup or contact the lab operator.');
    }else if(s.cancelled){tell('Stop requested. Waiting for verified source cleanup and traffic purge…');
    }else if(s.state==='capturing'){
      tell('2 of 3 · Capturing '+s.route+' · '+s.records+' retained · '+s.captureLeft+' seconds left · '+s.gaps+' gaps');
      actions(button('Stop and verify cleanup',id=>submit(id,'stop',{session:s.session}),true));
    }else if(!s.cleanup){
      tell('Source cleanup is unverified. Replay is disabled.',true);
      actions(button('Retry cleanup',id=>submit(id,'stop',{session:s.session})));
    }else if(s.ready){
      if(!s.matched||s.candidateHash!==hash)tell('This session belongs to a different policy or draft. Restore the reviewed draft before replay.',true);
      else if(s.reported){result=s;renderReport(s);sync()}
      else if(s.previewOnly)tell('Live replay is disabled. Review session status or purge the capture.');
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
    if(s.busy||s.state==='capturing'||s.state==='stopping'||s.cancelled&&!s.idle)timer=setTimeout(()=>execute(read),1500);
    else actions(button('Refresh status',read));
  }
  return {enter,leave,clear,active:()=>active,report:()=>result};
}
