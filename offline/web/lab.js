// All lab operations run inside the same local Rust WebAssembly worker.
const labOps={
 recovery:['Test interruption recovery','Verify a generated inverse at every independent step or simulate an atomic batch. This check generates its own recovery commands. Verify custom rollback separately in Configuration. Max 256 statements.',['base','network']],
 resilience:['Simulate a pool outage','Trace a new request through the selected pool and exported routes. Use a pool name or a comma-separated list of members. Leave blank for normal conditions.',['base','network']],
 approval:['Review signed decisions','Load the original and current exports, package, trusted public keys and optional receipt. Verify each decision and replay rollback before signing.',['base','current','package','trust','receipt','network','current_network']],
 preflight:['Check for drift','Load the original and fresh exports, the saved package and its separately retained pin. Any protected conflict blocks reuse.',['base','current','package','network','current_network']],
 postchange:['Verify the observed change','Load the original and post-change exports. The engine checks the expected model and tests rollback on the fresh export.',['base','current','package','network','current_network']],
 compatibility:['Compare TMOS releases','Audit the same configuration under each target. Add a TMSH batch to check proposed edits and rollback on each release.',['base','network','change','rollback']],
 ha:['Check a failover pair','Compare device groups, preferred failover order and selected shared objects. Include CM declarations in each side.',['base','peer','network','peer_network']],
 playback:['Replay a benchmark','Choose the original local manifest and the report from the lab CLI. The engine matches fingerprints and reruns the offline checks. This page never contacts the device.',['manifest','report']],
 parity:['Measure native agreement','Import a JSON array of paired merge cases. Device observations require confirmed alignment and matching input fingerprints.',['cases']]
};
const labNames={manifest:'Original benchmark manifest · JSON',report:'Recorded benchmark · JSON',trust:'Trusted public keys · JSON',receipt:'Signed receipt · optional',base:'Original bigip.conf',current:'Fresh bigip.conf',package:'Protected package · JSON',network:'Original network · optional',current_network:'Fresh network · if used',peer:'Peer bigip.conf',peer_network:'Peer network · optional',change:'TMSH batch · optional',rollback:'Rollback TMSH · optional',cases:'Paired cases · JSON'};
let activeLab='preflight',labFiles={},labWorker=null,labEpoch=0,labReport=null;
function jobWorker(input,done){
 const w=new Worker(workerURL);
 function complete(result){w.terminate();done(result)}
 w.onmessage=e=>complete(e.data.error?{status:'ERROR',reason:e.data.error}:e.data);
 w.onerror=()=>complete({status:'ERROR',reason:'Unable to run the local engine.'});
 w.postMessage({mode:11,base:input,change:'',network:'',target:''});return w
}
function clearLabResult(){
 labEpoch++;labWorker?.terminate();labWorker=null;labReport=null;$('labExport').disabled=true;$('labRun').disabled=false;
 $('labStatus').dataset.state='';$('labStatus').textContent='Ready for local input';$('labResult').replaceChildren();$('labMessage').textContent=''
}
function tabLab(op,reset=false){
 clearLabResult();
 if(reset||(op!==activeLab&&!(['preflight','postchange'].includes(op)&&['preflight','postchange'].includes(activeLab)))){
  labFiles={};$('pinValue').value='';for(const id of ['inject','ticket','outage','recoveryText','flowText','recoveryTarget'])$(id).value='';$('execution').value='sequential';$('recoveryCoverage').value='standard'
 }
 activeLab=op;
 $('recoveryFields').hidden=op!=='recovery';$('outageFields').hidden=op!=='resilience';$('signFields').hidden=op!=='approval';
 const [title,hint,fields]=labOps[op];
 $('labTitle').textContent=title;$('labHint').textContent=hint;
 $('labPin').hidden=!fields.includes('package');$('labTargets').hidden=op!=='compatibility';$('labFromConfig').hidden=['parity','playback'].includes(op);
 document.querySelectorAll('#labTabs button').forEach(b=>b.setAttribute('aria-pressed',b.dataset.op===op));
 const host=$('labFields');host.replaceChildren();
 for(const k of fields){
  const row=el('div','');row.className='chooseRow';const left=el('div','');
  left.append(el('strong',k==='base'&&op==='ha'?'Local bigip.conf':labNames[k]),el('small',labFiles[k]?.name||'No file selected'));
  const controls=el('div','');controls.className='controls';
  if(labFiles[k]){const x=el('button','Remove');x.className='link';x.onclick=()=>{delete labFiles[k];refreshLab()};controls.append(x)}
  const text=el('label',labFiles[k]?'Replace':'Choose file');text.className='btn';const file=el('input','');file.type='file';file.className='file';file.id='labFile-'+k;
  file.onchange=async()=>{
   const f=file.files[0];if(!f)return;
   clearLabResult();const ticket=labEpoch;delete labFiles[k];$('labRun').disabled=true;
   try{
    if(!f.size||f.size>limit)throw Error();
    const s=new TextDecoder('utf-8',{fatal:true}).decode(await f.arrayBuffer());
    if(ticket!==labEpoch)return;
    if(!s.trim())throw Error();
    labFiles[k]={name:f.name,text:s};refreshLab()
   }catch{if(ticket===labEpoch){refreshLab();$('labMessage').textContent='Choose nonempty UTF-8 text up to 32 MiB.'}}
  };
  text.append(file);controls.append(text);row.append(left,controls);host.append(row)
 }
}
function refreshLab(){const data=labFiles,pin=$('pinValue').value;const op=activeLab;clearLabResult();
 // Update files without resetting other fields on the current tab.
 labFiles=data;$('pinValue').value=pin;tabLab(op)
}
function putLab(k,text,name){if(text)labFiles[k]={text,name}}
function labRun(){
 clearLabResult();
 const object={operation:activeLab};let sub='';
 try{
 for(const k of labOps[activeLab][2]){
  const raw=labFiles[k]?.text;
  if(!raw)continue;
  if(['cases','package','trust','receipt','manifest','report'].includes(k)){
   const x=JSON.parse(raw);
   if(!x||typeof x!=='object'||Array.isArray(x)!==(k==='cases'))throw Error('Check the JSON file format.');
   sub+=',"'+k+'":'+raw
  }else object[k]=raw
 }
 if(activeLab==='recovery'){
  object.execution=$('execution').value;object.target=$('recoveryTarget').value.trim();object.strict=$('recoveryCoverage').value==='strict';object.change=$('recoveryText').value;
  if($('inject').value!=='')object.fail_before=Number($('inject').value)
 }
 if(activeLab==='resilience'){object.down=$('outage').value;object.flow=$('flowText').value}
 if(activeLab==='approval'){object.ticket=$('ticket').value.trim();if(!labFiles.trust)throw Error('Choose the independently trusted public keys.')}
 if(activeLab==='compatibility'){object.targets=$('releaseList').value;object.mode=object.change?'transaction':'audit'}
 if(!originReady())throw Error('Load the required files before running this check.');
 if(!$('labPin').hidden){object.pin=$('pinValue').value.trim();if(!/^[a-f0-9]{64}$/.test(object.pin))throw Error('Enter the 64-character package pin saved at creation.')}
 const body=JSON.stringify(object).slice(0,-1)+sub+'}';
 if(new TextEncoder().encode(body).length>limit)throw Error('The entire request exceeds 32 MiB.');
 $('labRun').disabled=true;$('labStatus').textContent='Checking local exports…';
 const stamp=labEpoch;
 labWorker=jobWorker(body,r=>{if(stamp!==labEpoch)return;labWorker=null;$('labRun').disabled=false;showLab(r)})
 }catch(e){$('labMessage').textContent=e instanceof SyntaxError?'Invalid JSON file.':e.message}
 function originReady(){
  if(activeLab==='playback')return !!(labFiles.manifest&&labFiles.report);
  return activeLab==='parity'?!!labFiles.cases:!!labFiles.base&&($('labPin').hidden||!!(labFiles.current&&labFiles.package))
 }
}
function showLab(r){
 labReport=r;$('labExport').disabled=false;
 const out=$('labResult');out.replaceChildren();const status=$('labStatus');status.dataset.state=r.status;
 status.replaceChildren(el('strong',r.status+' · '+labOps[activeLab][0]),el('p',r.reason||r.notice||r.scope||r.findings?.[0]?.message||''));
 if(r.status==='ERROR'||!r.operation)return;
 function metric(key,val){const row=el('div','');row.className='metric';row.append(el('span',key),el('strong',val==null?'Unknown':val===true?'Yes':val===false?'No':String(val)));out.append(row)}
 function entry(title,sub,notes=[]){const a=el('article','');a.append(el('strong',title),el('p',sub));for(const s of notes)a.append(el('small',s));out.append(a)}
 if(r.operation==='recovery'){
  metric('Command model',r.execution);metric('Accepted / submitted',r.accepted+' / '+r.total);metric('Stopped at',r.failed_step||'End');metric('Recovery',r.recovery?.status);metric('Change decision',r.decision);
  if(r.recovery?.script&&r.recovery.matches_baseline){
   const btn=el('button','Save verified recovery · '+r.recovery.command_count+' commands');btn.id='saveRecovery';btn.onclick=()=>save('recovery.tmsh',r.recovery.script);out.append(btn)
  }
  for(const f of r.findings||[])entry(f.code,f.message,[f.remediation||'']);
  for(const s of r.steps||[])entry(s.step+' · '+s.status,s.object||'Execution stopped',[s.undo?'Rollback · '+s.undo:'',s.reason||'',s.reverse_command||''].filter(Boolean))
 }else if(r.operation==='resilience'){
  metric('Virtual server',r.trace.virtual);metric('Selected pool',r.pool||r.trace.outcome);metric('Eligible before / after',r.eligible_before+' / '+r.eligible_after);
  metric('Unsupported routes',r.unsupported_routes);
  for(const w of r.trace.warnings)entry('Review',w);
  if(r.priority_or_threshold_review)entry('Review','Priority or availability thresholds need human review.');
  for(const m of r.members)entry(m.member,m.failed?'Simulated outage':m.eligible_after?'Eligible':'Administratively disabled',[m.route.status==='MATCH'?m.route.route+' /'+m.route.prefix+' · via '+m.route.via:m.route.status])
 }else if(r.operation==='approval'){
  if(!r.state)return;
  metric('Ticket',r.ticket);metric('Signatures',r.state);metric('Preflight',r.preflight);metric('Risk',r.risk);metric('Rollback verified',r.rollback_verified);
  metric('Author / reviewer',r.author+' / '+r.reviewer);metric('Mode',r.mode);metric('Target TMOS',r.target);
  const plan=JSON.parse(labFiles.package.text).plan;
  for(const [label,txt] of [['Proposed change',plan.change],['Verified rollback',plan.rollback]]){
   const d=el('details','');d.append(el('summary',label));const view=el('pre',txt);view.className='reviewText';d.append(view);out.append(d)
  }
  for(const e of r.receipt.events)entry(e.action.toUpperCase(),e.actor,[new Date(e.time*1000).toISOString()]);
  if(r.receipt.events.length)entry('Audit head',r.receipt.head);
  if(['DRAFT','SUBMITTED'].includes(r.state)){
   const button=el('button','Save signing request');button.id='saveRequest';button.onclick=()=>{
    const job={operation:'approval',pin:$('pinValue').value.trim(),ticket:r.ticket};
    for(const k of ['base','current','network','current_network'])if(labFiles[k])job[k]=labFiles[k].text;
    job.package=JSON.parse(labFiles.package.text);
    if(r.state==='SUBMITTED')job.receipt=r.receipt;
    save('signing-request.json',JSON.stringify(job))
   };out.append(button);
   entry('Next step','Run locally with your own key. Verify the ticket, package pin and review before signing.', ['bigip-offline review-signatures signing-request.json trust.json '+(r.state==='DRAFT'?'submit author.key':'approve reviewer.key')+' --out receipt.json'])
  }
 }else if(r.operation==='ha'){
  metric('Shared configuration',r.sync_model);metric('Local device',r.local.self);metric('Peer device',r.peer?.self);metric('Differing declarations',r.difference_count);
  for(const side of [r.local,r.peer].filter(Boolean)){
   out.append(el('h3',side.self||'Device'));
   for(const g of side.groups.slice(0,30))entry(g.group,g.type+' · auto-sync '+(g.auto_sync||'unspecified'),[g.devices.join(' · ')]);
   for(const g of side.traffic_groups.slice(0,30))entry(g.group,'Preferred order · '+(g.order.join(' → ')||'unknown'),g.resources.slice(0,20))
  }
  for(const d of r.differences.slice(0,40))entry(d.object,d.difference);
  for(const f of r.findings.slice(0,40))entry(f.code,(f.side||'local')+' · '+f.message,[f.object])
 }else if(r.operation==='compatibility'){
  for(const row of r.releases){
   entry('TMOS '+row.target+' · '+row.status,row.distinct_codes.length?'Release differences · '+row.distinct_codes.join(', '):'No distinct finding codes',[(row.rollback?'Rollback · '+row.rollback.status+' · ':'')+row.finding_count+' findings',...row.findings.map(f=>f.code+' · '+f.message)])
  }
 }else if(r.operation==='parity'){
  const pct=v=>v==null?'Unmeasured':v+'%';
  if(r.replayed)metric('Offline replay · build',r.build);
  const device=r.device;
  const tiles=el('div','');tiles.className='scoreTiles';
  for(const [title,number] of [['Device agreement',pct(device.agreement_percent)],['Decisive device cases',device.decisive],['False passes',device.false_pass],['False rejections',device.false_reject]]){
   const tile=el('div','');tile.append(el('small',title),el('strong',String(number)));tiles.append(tile)
  }
  out.append(tiles);
  const all=r.cases.filter(x=>x.source==='device').length;
  if(!device.decisive)out.append(el('p','No decisive device results. Synthetic fixtures are shown separately.'));
  else{
   metric('Decision coverage',pct(device.decision_coverage_percent));metric('Reviews / excluded',device.reviews+' / '+device.excluded);
   metric('False pass rate among decided native rejections',pct(device.false_pass_percent_of_decided_native_rejections));
   metric('False rejection rate among decided native passes',pct(device.false_reject_percent_of_decided_native_passes));
   metric('Device sample size',all)
  }
  for(const [key,label] of [['device','Device results by TMOS release'],['fixture','Synthetic fixtures']]){
   const groups=r.by_mode.filter(x=>x.source===key);if(!groups.length)continue;
   out.append(el('h3',label));
   for(const group of groups){
    const x=group.metrics;entry(group.target+' · '+group.mode,pct(x.agreement_percent)+' agreement · '+x.decisive+' decisive',[
     'False passes '+x.false_pass+' · False rejections '+x.false_reject,'Decision coverage '+pct(x.decision_coverage_percent)+' · Reviews '+x.reviews+' · Excluded '+x.excluded])
   }
  }
  const filter=el('select','');filter.id='caseFilter';filter.setAttribute('aria-label','Filter comparison results');
  for(const [value,label] of [['all','All comparisons'],['diff','Disagreements'],['exclude','Reviews and exclusions']])filter.add(new Option(label,value));
  const list=el('div','');out.append(filter,list);
  function rows(){
   list.replaceChildren();
   for(const x of r.cases){
    const tag=x.classification;
    if(filter.value==='diff'&&!tag.startsWith('FALSE_')||filter.value==='exclude'&&!['EXCLUDED','REVIEW'].includes(tag))continue;
    const row=el('article','');row.dataset.tag=tag;
    row.append(el('strong',x.id+' · '+tag),el('p',x.source+' · '+x.target+' · '+x.mode),el('small','Local '+x.prediction+' · Native '+x.native+' · Rollback '+(x.rollback_gate||'unknown')));
    if(x.exclusion||x.message_category)row.append(el('small',x.exclusion||x.message_category));
    list.append(row)
   }
   if(!list.childElementCount)list.append(el('p','No matching cases.'))
  }
  filter.onchange=rows;rows();
 }else{
  metric('Decision',r.decision);metric('Rollback verified',r.rollback_verified);metric('Drifted objects',r.drift_count);metric('Protected conflicts',r.conflict_count);
  metric('Matches expected configuration',r.matches_expected);metric('Matches original configuration',r.matches_original);
  metric('Release changed',r.version_changed);metric('Target conflicts with header',r.target_mismatch);metric('Unrelated edits preserved',r.preserves_unrelated_changes);
  for(const d of r.differences){const digest=x=>x?x.slice(0,12):'Absent';entry(d.object,d.protected?'Protected dependency':'Other change',['Original '+digest(d.original)+' · Proposed '+digest(d.expected)+' · Current '+digest(d.current)])}
 }
}
$('labTabs').querySelectorAll('button').forEach(b=>b.onclick=()=>{if(b.dataset.op!==activeLab)tabLab(b.dataset.op)});
for(const id of ['inject','ticket','outage','recoveryText','flowText','execution','recoveryCoverage','recoveryTarget'])$(id).oninput=clearLabResult;
$('pinValue').oninput=$('releaseList').oninput=clearLabResult;
$('labClear').onclick=()=>tabLab(activeLab,true);$('labRun').onclick=labRun;
$('labExport').onclick=()=>save(activeLab+'-report.json',JSON.stringify(labReport,null,2));
$('labFromConfig').onclick=()=>{
 if(!base||!loaded){$('labMessage').textContent='Load the original configuration on the Configuration tab first.';return}
 delete labFiles.network;putLab('base',base,'Configuration tab');putLab('network',network,'Network companion');
 if(activeLab==='recovery'){
  $('recoveryText').value=mode===7?editor.value:'';$('recoveryTarget').value=$('target').value;$('recoveryCoverage').value=$('strict').checked?'strict':'standard';
  if(manual.checked)$('labHint').textContent='Recovery generates its own per-step inverses. Check the supplied rollback separately in Configuration.'
 }
 if(activeLab==='resilience'&&requestFlow())$('flowText').value=requestFlow();
 if(activeLab==='compatibility'){delete labFiles.rollback;delete labFiles.change;if(mode===7){putLab('change',editor.value,'Current batch');if(manual.checked)putLab('rollback',undo.value,'Current rollback')}}
 refreshLab()
};
$('labExample').onclick=()=>{
 if(Object.keys(labFiles).length&&!confirm('Replace these lab inputs with a synthetic example?'))return;
 tabLab(activeLab,true);
 if(activeLab==='recovery'){putLab('base',%%RISK_BASE%%,'risk.conf');$('recoveryText').value=%%RISK_TX%%+'modify ltm virtual orders-api pool missing\n'}
 else if(activeLab==='resilience'){putLab('base',%%RISK_BASE%%,'risk.conf');putLab('network',%%ROUTES%%,'routes.conf');$('flowText').value=%%FLOW_REQ%%;$('outage').value='/Common/orders-b:8080'}
 else if(activeLab==='ha'){putLab('base',%%HA_A%%,'ha-a.conf');putLab('peer',%%HA_B%%,'ha-b.conf')}
 else if(activeLab==='compatibility'){putLab('base',%%VERSIONS%%,'versions.conf');$('releaseList').value='12.0,13.1,14.0,17.5.1.6'}
 else if(activeLab==='playback'){putLab('manifest',%%LAB_MANIFEST%%,'benchmark.json');putLab('report',%%LAB_RECORD%%,'fixture-recording.json')}
 else if(activeLab==='parity')putLab('cases',%%PARITY%%,'parity.json');
 else{
  const b=%%RISK_BASE%%;putLab('base',b,'risk.conf');putLab('current',activeLab==='preflight'?b.replaceAll('192.0.2.11','192.0.2.17'):b.replace('monitor /Common/http','monitor /Common/tcp'),'Fresh example');
  if(activeLab==='approval'){
   putLab('current',b,'Fresh export');$('ticket').value='CHG-025';
   putLab('trust',JSON.stringify({author:{id:'sample-author',public_key:'I7A5F+0sLX6wWbgRz1Rp1to1ntLVBKljliVTsfYytDM='},reviewer:{id:'sample-reviewer',public_key:'+tx4VakO7V35kMKPfnng1o/4d+/c5qQCr9SLkt22/Zc='}}),'Example public keys only')
  }
  const stamp=labEpoch;
  labWorker=jobWorker(JSON.stringify({operation:'package',mode:'transaction',base:b,change:'modify ltm pool orders monitor tcp'}),r=>{
   if(stamp!==labEpoch)return;
   if(!r.package){showLab(r);return}
   putLab('package',JSON.stringify(r.package),'Example plan');$('pinValue').value=r.pin;refreshLab();labRun()
  });return
 }
 refreshLab();labRun()
};
function addBundle(r,controls,box){
 if(!r.rollback_gate?.verified||!r.rollback_gate.required||r.status!=='PASS'||r.change_report.decision==='BLOCK')return;
 const btn=el('button','Build protected package');btn.id='makeBundle';controls.append(btn);
 const info=el('div','');info.id='bundleInfo';box.append(info);
 btn.onclick=()=>{
  btn.disabled=true;info.textContent='Rechecking the selected plan…';
  const q={operation:'package',base,network,change:editor.value,mode:r.mode,strict:r.strict,target:$('target').value.trim()};
  if(manual.checked)q.rollback=undo.value;
  if(r.suite)q.suite=suiteText.value;
  if(r.flow)q.flow=requestFlow();
  const payload=JSON.stringify(q);
  if(new TextEncoder().encode(payload).length>limit){info.textContent='Combined input exceeds the 32 MiB job limit.';btn.disabled=false;return}
  jobWorker(payload,result=>{
   if(!info.isConnected)return;
   btn.disabled=false;info.replaceChildren();
   if(!result.package){info.textContent=result.reason||'A protected change package could not be built.';return}
   const pin=el('input','');pin.className='pinRead';pin.readOnly=true;pin.value=result.pin;pin.id='bundlePin';pin.onclick=()=>pin.select();
   const download=el('button','Save package');download.id='bundleSave';download.onclick=()=>save('protected-change.json',JSON.stringify(result.package,null,2));
   const retain=el('button','Save pin separately');retain.onclick=()=>save('change-pin.txt',result.pin);
   const open=el('button','Check fresh export');open.id='bundleOpen';open.onclick=()=>{
    tabLab('preflight',true);putLab('base',q.base,'Original configuration');putLab('network',q.network,'Network companion');
    putLab('package',JSON.stringify(result.package),'Verified in this tab');$('pinValue').value=result.pin;refreshLab();showTool(11)
   };
   const tools=el('div','');tools.className='controls';tools.append(download,retain,open);
   info.append(el('strong','Package pin · SHA-256'),pin,el('p',result.notice),tools)
  })
 }
}
tabLab('preflight',true);
