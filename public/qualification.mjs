import {appendReview} from './rc88-review.mjs';
const element=(tag,text)=>{
 const el=document.createElement(tag);
 el.textContent=text;
 return el;
};
function recoveryMethod(row){
 const proof=row.nativeRecovery;
 const modeled=row.verdict==='PASS'&&row.rollback===1&&proof?.method==='live'&&row.checkpoint?.prefixes===proof.objects&&row.structural===null;
 if(row.status!=='ACCEPTED'||(!modeled&&(row.verdict!=='REVIEW'||row.rollback))||
    row.sources.every(s=>s[0]==='VCMP')||!Number.isSafeInteger(proof?.objects)||proof.objects<1)return null;
 return ['live','transaction','unchanged','verify-only'].includes(proof.method)?proof.method:null;
}
export async function compareProvisioning(row,inspect){
 const {modules,undo,example}=row.recoveryControl;
 const {change,original,provisioned}=example;
 const require=ok=>{if(!ok)throw Error('Provisioning comparison unverified')};
 require(row.reviewAction==='visibility'&&row.status==='ACCEPTED'&&row.verdict==='REVIEW'&&row.rollback===0&&
  row.version==='17.5.1.6'&&row.build==='0.0.25'&&row.validation87?.template===false&&
  row.recoveryControl.modeledRollback===true&&modules!==row.modules&&
  !/password|private-key|@EPHEMERAL@/i.test(change));
 const profile=base=>base.trimEnd().split('\n').slice(1).map(line=>/^sys provision ([a-z]+) \{ level nominal \}$/.exec(line)?.[1]).sort().join(',');
 require(profile(original)===row.modules&&profile(provisioned)===modules);
 const {boundMergeRecovery}=await import('./rollback-evidence.mjs');
 const check=async(base,manual=false)=>{
  const r=await inspect({mode:manual?9:1,strict:true,base,change,network:'',target:row.version+(manual?'\n'+undo:'')});
  require(r.strict===true&&r.mode==='merge'&&r.native_verified===false&&r.rollback_gate?.required===true);
  return r;
 };
 const held=await check(original);
 require(held.status==='REVIEW'&&held.rollback_gate.verified===false&&held.rollback_gate.status==='BLOCKED');
 const fixed=await check(provisioned);
 require(await boundMergeRecovery(fixed,provisioned,change)&&fixed.generated_rollback.script===undo&&
  held.change_report.sha256.proposal===fixed.change_report.sha256.proposal);
 const replay=await check(provisioned,true);
 require(replay.status==='PASS'&&replay.rollback_gate.source==='supplied'&&replay.rollback_gate.verified===true&&
  replay.rollback_gate.status==='VERIFIED'&&replay.manual_rollback?.status==='PASS'&&replay.manual_rollback.matches_baseline===true&&
  ['baseline','proposal','rollback'].every(k=>replay.change_report.sha256[k]===fixed.change_report.sha256[k]));
 return {original:'REVIEW',alternative:'PASS',deploymentEnabled:false};
}
function comparisonButton(detail,row){
 const button=element('button','Compare module sets offline');
 button.type='button';
 const result=element('p','');
 button.onclick=async()=>{
  button.disabled=true;
  result.textContent='Testing the same declaration with both lab baselines…';
  let worker;
  try{
   worker=new Worker('/offline-worker.js');
   await compareProvisioning(row,data=>new Promise((resolve,reject)=>{
    const timer=setTimeout(reject,10000);
    worker.onmessage=e=>{clearTimeout(timer);resolve(e.data)};
    worker.onerror=()=>{clearTimeout(timer);reject()};
    worker.postMessage(data);
   }));
   result.textContent='Original '+row.modules+' remains under review. Offline rollback passed with '+row.recoveryControl.modules+' only. Both baselines are synthetic. No device was contacted.';
  }catch{
   result.textContent='Comparison unverified. Use localhost or HTTPS and check the offline worker. Keep the original on hold.';
  }finally{worker?.terminate();button.disabled=false}
 };
 detail.append(button,result);
}
export function dashboard(root,data){
 const {rows,fields,topics}=data;
 const scopes=[...new Set(rows.flatMap(r=>r.sources.map(s=>s[0])))].sort();
 const filter=element('div','');
 filter.className='actions';
 function control(name,input){
  const label=element('label',name);
  label.append(input);
  filter.append(label);
  return input;
 }
 function menu(name,list){
  const select=control(name,element('select',''));
  for(const value of list) select.add(new Option(value,value));
  return select;
 }
 const platform=menu('Platform',['All evidence','VE scope','Hardware only']);
 platform.value='VE scope';
 const scope=menu('Workflow',['All workflows',...scopes]);
 const state=menu('Outcome',['All cases','Accepted under review','Verified rollback','Rejected','Warning or inconclusive','Structural match only','No structural replay','Synthetic checkpoint match','Checkpoint under review']);
 const recovery=menu('VE recovery',['All methods','Live recovery','Validate and discard','Already configured','Verify-merge only','Readback unavailable','Restored setting','Residual configuration']);
 const actions=new Map([
  ['All actions',null],['Verified alternative','alternative'],['Check object visibility','visibility'],
  ['Check settings recovery','platform'],['Test credentials separately','credentials'],['Requires hardware','hardware']
 ]);
 const actionFilter=menu('Review action',[...actions.keys()]);
 const query=control('Search evidence',element('input',''));
 query.type='search';
 query.placeholder='Case, error or finding';
 const stats=element('div','');
 stats.className='qStats';
 const list=element('div','');
 const info=element('p','');
 info.setAttribute('role','status');
 const more=element('button','Show more');
 const catalog=element('details','');
 catalog.append(element('summary',topics+' help topics · candidate fields by TMSH namespace'),
  element('p',Object.entries(fields).map(([k,n])=>k+' '+n).join(' · ')));
 const runtime=element('details','');
 runtime.append(element('summary','Isolated traffic samples · IPv4 and IPv6'),
  element('p','The two-tier HTTP pool moved all eight probes to the second origin during an outage on both address families. IPv6 recovery required stable traffic and the original priority group. The monitored GTM pool answered east, then west during an outage, then east after recovery. A separate four-module run confirmed staged and enforced filtering, WAF rejection and DNS resolution. Other samples use IPv4. LTM served FastHTTP and source affinity requests. DNS returned A records over UDP and TCP, including a combined HTTPS cookie test. ASM on LTM blocked QATEST between two successful GETs. AFM blocked one source for ICMP and LTM HTTP traffic. Both sources recovered after removal. These samples do not cover every proposal.'));
 runtime.append(element('strong','HTTP service recovery on TMOS 17.5.1.6'),
  element('p','An isolated priority change moved traffic from A to B. In a separate test, 16 HTTP 503 responses triggered rollback. Both runs ended with 16 healthy responses from A and an exact configuration match. Startup traffic was mixed before convergence. These tests cover a standalone lab only.'));
 const ve=rows.filter(r=>r.status==='ACCEPTED'&&!r.sources.every(s=>s[0]==='VCMP'));
 const passed=ve.filter(r=>r.verdict==='PASS'&&r.rollback===1).length;
 const reviews=element('button','Show VE reviews');
 reviews.type='button';
 reviews.onclick=()=>{
  platform.value='VE scope';
  for(const input of [scope,recovery,actionFilter])input.selectedIndex=0;
  query.value='';
  state.value='Accepted under review';
  render();
 };
 root.replaceChildren(element('h3','Appliance qualification'),
  element('p','VE scope · '+passed+' of '+ve.length+' accepted cases passed strict offline rollback. '+ve.filter(r=>r.verdict==='REVIEW').length+' need review. Hardware is excluded.'),
  reviews,
  element('p','Recorded lab evidence only. Counts use distinct inputs per build and provisioning. A native acceptance can still require offline review. No deployment authorization.'),
  filter,stats,info,catalog,runtime,list,more);
 let results=[],shown=0;
 function append(){
  for(const r of results.slice(shown,shown+25)){
   const detail=element('details','');
   detail.append(element('summary',r.sources[0][2]+' · '+r.status+' / '+(r.verdict??'No replay')),
    element('p','TMOS '+r.version+' build '+r.build+' · '+r.modules+' · '+(r.rollback?'Offline rollback verified':'Offline rollback unverified')));
   if(r.sources.every(s=>s[0]==='VCMP'))detail.append(element('p','Hardware only. Declaration acceptance does not establish guest support on Virtual Edition.'));
   if(r.validation87){
    const evidence=r.validation87;
    detail.append(element('strong','RC.87 recorded merge check'),
     ...(evidence.original?[element('p','Historical case '+evidence.original+' on '+r.modules+'.')]:[]),
     element('p','MCPD accepted the '+(evidence.template?'template with a temporary lab value':'lab declaration')+
      ' on '+evidence.profiles.map(v=>v.toUpperCase().replaceAll(',',' + ')).join(' and ')+'. '+
      (evidence.matching?'The original module mix was included.':'The original module mix was unavailable.')+
      (evidence.template?' Customer credentials were not tested.':'')+
      ' This check did not apply the change or prove restoration.'));
   }
   appendReview(detail,r,rows);
   if(r.findings.length)detail.append(element('p',r.findings.join(' · ')));
   if(r.reviewAction==='alternative'&&r.verdict==='REVIEW'&&!r.rollback){
    const fix=r.correction;
    const target=rows.find(row=>row.version===r.version&&row.build===r.build&&row.modules===r.modules&&
     row.sources.some(s=>s[1]===fix?.reference)&&row.status==='ACCEPTED'&&row.verdict==='PASS'&&row.rollback===1);
    if(target){
     const rollback=element('details','');
     rollback.append(element('summary','View alternative rollback'),element('pre',fix.undo));
     detail.append(element('strong','Verified alternative'),element('p',fix.reason),
      element('p','Original setting'),element('code',fix.before),
      element('p','Alternative setting'),element('code',fix.after),
      element('p',fix.reference+' passed recorded MCPD merge validation and offline rollback with the same build and modules. The original remains under review.'),
      rollback);
    }
   }else if(r.reviewAction==='credentials'){
    detail.append(element('strong','A temporary LDAP value was used in the lab'),
     element('p','The placeholder cannot verify a bind. Test authentication and recovery with an isolated directory on an authorized sandbox. Keep credentials out of the configuration editor.'));
   }
   const method=recoveryMethod(r);
   if(r.hiddenNamespace)detail.append(element('strong','Readback unavailable on this VE'));
   if(method&&r.platformExercise){
    const {outcome,detail:message}=r.platformExercise;
    detail.append(element('strong',outcome==='matched'?'VE setting restored':outcome==='unchanged'?'Already configured':'Recovery requires review'),
     element('p',message),element('p','Strict rollback remains under review. Deployment is blocked.'));
   }else if(method==='verify-only'){
    detail.append(element('strong','Blocked by a module license warning'),
     element('p','The VE reported ModuleNotLicensed. The proposed schedule and the original setting each passed verify-merge separately. No combined transaction or live recovery ran. Confirm licensing and repeat on a qualified target.'));
   }else if(method==='unchanged'){
    detail.append(element('strong','Already configured'),
     element('p','SSLO was already nominal. MCPD checked the identical request with verify-merge and the baseline matched afterward. No provisioning transition or live recovery was tested.'));
   }else if(method){
    const n=r.nativeRecovery.objects;
    const objects=n+(n===1?' object':' objects');
    detail.append(element('strong',method==='live'?'Live recovery on the VE':'Validate and discard on the VE'),
     element('p',method==='live'?
      'The lab applied the change, read back '+objects+', removed '+(n===1?'it':'them')+' and confirmed the baseline matched.':
      'MCPD validated the forward and inverse commands for '+objects+' together in one transaction. The lab discarded it without applying the changes. Live restoration remains untested.'),
     element('p',r.rollback===1?
      'The generated inverse also restored the offline baseline. This lab result applies only to the recorded configuration and provisioning. Deployment remains blocked.':
      'Strict offline rollback still requires review. Deployment remains blocked.'));
   }
   if(r.checkpoint){
    const {prefixes,updated}=r.checkpoint;
    detail.append(element('p','Synthetic checkpoint matched after '+prefixes+
     (prefixes===1?' merge step. ':' merge steps, including recovery at each intermediate step. ')+
     (updated?'Restored prior settings. ':'Removed added declarations. ')+
     'Unrelated settings were retained. Drift and missing changes were detected. This offline check cannot authorize deployment.'));
   }
   if(r.structural!==null)detail.append(element('p',r.structural?
    'The inverse restored the empty lab baseline in the offline model.':
    'No command inverse was replayed offline for this object type. Capture the original state and verify a recovery plan on a trusted lab.'));
   for(const reason of r.guidance)detail.append(element('p',reason));
   if(r.hiddenNamespace&&r.recoveryControl){
    const control=r.recoveryControl;
    const target=rows.find(row=>row.modules===control.modules&&recoveryMethod(row)==='live'&&
     row.sources.some(s=>s[1]===control.reference));
    const objects=target?.nativeRecovery.objects??control.externalObjects;
    if(objects){
     const inspect=element('button','View provisioned recovery');
     inspect.type='button';
     inspect.onclick=()=>{
      inspect.replaceWith(element('p',control.reference+' / '+r.version+' build '+r.build+
       ' / '+control.modules+' / '+objects+(objects===1?' object':' objects')+' checked and restored on the VE. This result applies only to that provisioning.'));
     };
     detail.append(inspect);
     if(control.modeledRollback===true){
      if(control.example&&r.reviewAction==='visibility'&&!r.validation87?.template)comparisonButton(detail,r);
      detail.append(element('p','Offline restoration passed for the '+control.modules+' control only. The original configuration still needs review.'),
       element('pre',control.undo));
     }
    }
   }
   if(r.effectiveControl){
    detail.append(element('strong','Conditional analytics recovery'),
     element('p','Only use this inverse if the original stanza exists and all three effective settings match. An empty or missing stanza is insufficient.'),
     element('pre',r.effectiveControl.original),element('p','Modeled undo for these values only'),
     element('pre',r.effectiveControl.undo));
   }
   if(r.omissionControl){
    detail.append(element('strong','Already enabled in the recorded lab'),
     element('pre',r.omissionControl.original),
     element('p','If the current setting matches, omit the redundant change and verify the remaining plan. Disabling the module would change the original state.'));
   }
   if(r.baselineControl){
    detail.append(element('strong','Offline recovery requires this exact original setting'),
     element('pre',r.baselineControl.original),element('p','Modeled undo for this setting only'),
     element('pre',r.baselineControl.undo));
   }
   for(const fix of r.remedies??[]){
    const title=fix.kind==='DISCARDED'?'Validated transaction, then discarded':
     fix.kind==='LIVE_ONLY'?'Live workspace alternative only':
     fix.sameContext?'Correction accepted under matching conditions':'Correction accepted under different conditions';
    detail.append(element('strong',title),element('p',fix.reason),element('p',fix.reference));
    if(fix.target){
     detail.append(element('p',fix.modules+' / '+(fix.rollback?'Offline rollback verified':'Offline rollback requires review')));
     const action=element('button','View corrected case');
     action.type='button';
     action.onclick=()=>{
      const target=rows.find(row=>row.sources.some(s=>s[1]===fix.target));
      if(!target)return;
      const summary=element('p',[target.sources[0][2],target.version,target.build,target.status,target.verdict,...target.guidance].join(' / '));
      action.replaceWith(summary);
     };
     detail.append(action);
    }
   }
   for(const [group,ref,label,code,kind,reason,control,other] of r.sources)
    detail.append(element('p',[group,ref,label,code,...(r.remedies?[]:[kind,reason,control,other])].filter(Boolean).join(' / ')));
   list.append(detail);
   shown++;
  }
  more.hidden=shown>=results.length;
  info.textContent=shown+' of '+results.length+' cases shown';
 }
 function render(){
  const term=query.value.trim().toLowerCase();
  const method=[null,'live','transaction','unchanged','verify-only','hidden','matched','residue'][recovery.selectedIndex];
  const action=actions.get(actionFilter.value);
  results=rows.filter(r=>(!action||r.reviewAction===action)&&(!method||(method==='hidden'?!!r.hiddenNamespace:(r.platformExercise?.outcome??recoveryMethod(r))===method))&&(!platform.selectedIndex||
    r.sources.every(s=>s[0]==='VCMP')===(platform.selectedIndex===2))&&(!scope.selectedIndex||r.sources.some(s=>s[0]===scope.value))&&
   [true,r.status==='ACCEPTED'&&r.verdict==='REVIEW',r.rollback===1,r.status.endsWith('REJECTED'),
    r.status.endsWith('WARNING')||r.status==='INCONCLUSIVE',r.structural===true,r.structural===false,
    !!r.checkpoint,!!r.checkpoint&&r.verdict==='REVIEW'][state.selectedIndex]&&
   (!term||JSON.stringify(r).toLowerCase().includes(term)));
  stats.replaceChildren();
  for(const [name,test] of [['Native accepts',r=>r.status==='ACCEPTED'],['Offline rollback',r=>r.rollback],
   ['Accepted under review',r=>r.status==='ACCEPTED'&&r.verdict==='REVIEW'],['Rejected',r=>r.status.endsWith('REJECTED')]]){
   const box=element('div',name);
   box.prepend(element('strong',String(results.filter(test).length)));
   stats.append(box);
  }
  list.replaceChildren();
  shown=0;
  append();
 }
 filter.oninput=render;
 more.onclick=append;
 render();
}
