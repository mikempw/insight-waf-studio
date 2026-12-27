import {appendReview,comparison,controlDigest,serviceAdvice} from './rc88-review.mjs';
const element=(tag,text)=>{
 const el=document.createElement(tag);
 el.textContent=text;
 return el;
};
// Check the same evidence for row labels, counts, filters and linked fixes.
// A structural replay can match while the strict rollback gate remains closed.
function verifiedRollback(row){
 const checkpoint=row?.checkpoint;
 return row?.status==='ACCEPTED'&&row.verdict==='PASS'&&row.rollback===1&&
  row.structural===null&&!row.reviewAction&&row.findings?.length===0&&
  Number.isSafeInteger(checkpoint?.prefixes)&&checkpoint.prefixes>0&&
  Number.isSafeInteger(checkpoint.updated)&&checkpoint.updated>=0&&checkpoint.updated<=checkpoint.prefixes;
}
function mergeEvidence(row,evidence){
 const profiles=evidence?.profiles;
 return row.version==='17.5.1.6'&&row.build==='0.0.25'&&Array.isArray(profiles)&&
  profiles.length>0&&new Set(profiles).size===profiles.length&&
  profiles.every(p=>p==='asm,ltm'||p==='apm,ltm')&&profiles.includes(row.modules)===evidence.matching&&
  evidence.template===(row.reviewAction==='credentials'||row.hiddenNamespace==='apm aaa ldap');
}
function linkedCase(rows,source,modules,reference){
 if(!reference)return null;
 const matches=rows.filter(r=>r.version===source.version&&r.build===source.build&&r.modules===modules&&
  r.sources.some(s=>s[1]===reference));
 return matches.length===1&&matches[0].status==='ACCEPTED'?matches[0]:null;
}
function recoveryMethod(row){
 const proof=row.nativeRecovery;
 const modeled=verifiedRollback(row)&&proof?.method==='live'&&row.checkpoint.prefixes===proof.objects;
 if(row.status!=='ACCEPTED'||(!modeled&&(row.verdict!=='REVIEW'||row.rollback))||
    row.sources.every(s=>s[0]==='VCMP')||!Number.isSafeInteger(proof?.objects)||proof.objects<1)return null;
 return ['live','transaction','unchanged','verify-only'].includes(proof.method)?proof.method:null;
}
export async function compareProvisioning(row,inspect){
 const {modules,undo,example}=row.recoveryControl;
 const {change,original,provisioned}=example;
 const require=ok=>{if(!ok)throw Error('Provisioning comparison unverified')};
 const expected=controlDigest(row);
 require(expected&&row.reviewAction==='visibility'&&row.status==='ACCEPTED'&&row.verdict==='REVIEW'&&row.rollback===0&&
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
 require(held.change_report?.sha256?.proposal===expected);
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
// Replay only the synthetic setting example. Historical results remain immutable.
export async function comparePlatform(row,inspect){
 const require=ok=>{if(!ok)throw Error('Platform replay unverified')};
 const {base,change,modules,baseline,sha256}=row.platformExample;
 const {outcome}=row.platformExercise;
 const {baselineControl,effectiveControl,omissionControl}=row;
 require(row.reviewAction==='platform'&&row.status==='ACCEPTED'&&row.verdict==='REVIEW'&&row.rollback===0&&
  row.version==='17.5.1.6'&&row.build==='0.0.25'&&row.validation87?.template===false&&
  modules===row.modules&&typeof base==='string'&&typeof change==='string'&&
  !/password|private-key|@EPHEMERAL@/i.test(base+change));
 const sslo=change==='sys provision sslo { level nominal }\n';
 const nominal=modules.split(',').includes('sslo');
 const analytics=change.startsWith('analytics global-settings { ');
 if(sslo){
  require(outcome===(nominal?'unchanged':'residue')&&!!omissionControl===nominal&&!effectiveControl&&!baselineControl);
 }else if(analytics){
  require(outcome==='residue'&&effectiveControl&&!baselineControl&&!omissionControl);
 }else{
  require(outcome==='matched'&&baselineControl&&!effectiveControl&&!omissionControl&&
   /^sys (ntp|url-db download-schedule urldb) \{ /.test(change));
 }
 const check=async(original,undo)=>{
  const r=await inspect({mode:undo?9:1,strict:true,base:original,change,network:'',target:row.version+(undo?'\n'+undo:'')});
  require(r.strict===true&&r.mode==='merge'&&r.target_version===row.version&&r.native_verified===false&&
   r.change_report?.sha256?.proposal===sha256&&r.rollback_gate?.required===(original===base||!nominal));
  return r;
 };
 const held=await check(base);
 require(held.status==='REVIEW'&&held.rollback_gate.verified===false&&held.rollback_gate.status==='BLOCKED'&&
  held.change_report.sha256.baseline===baseline);
 const result={original:'REVIEW',alternative:'BLOCKED',deploymentEnabled:false};
 if(sslo||analytics)require(held.findings.some(f=>f.code==='FIRST_USE_RESIDUE'));
 if(sslo){
  if(!nominal)return result;
  require(omissionControl.original+'\n'===change);
  const r=await check(base+change);
  require(r.change_report.sha256.baseline===row.platformExample.nominal&&
   r.status==='REVIEW'&&r.rollback_gate.required===false&&r.rollback_gate.verified===false&&
   r.rollback_gate.status==='NO_CHANGE'&&r.changes.length===1&&r.changes[0].object==='sys provision sslo'&&
   r.changes[0].action==='unchanged'&&r.generated_rollback.script===undefined);
  return {...result,alternative:'OMIT'};
 }
 const control=baselineControl??effectiveControl;
 const explicit=base+control.original+'\n',undo=control.undo+'\n';
 require(typeof control.original==='string'&&typeof control.undo==='string'&&
  !/password|private-key|@EPHEMERAL@/i.test(explicit+undo));
 const {boundMergeRecovery}=await import('./rollback-evidence.mjs');
 const generated=await check(explicit);
 require(await boundMergeRecovery(generated,explicit,change)&&generated.generated_rollback.script===undo&&
  generated.generated_rollback.command_count===1);
 const supplied=await check(explicit,undo);
 require(supplied.status==='PASS'&&supplied.forward_status==='PASS'&&supplied.rollback_gate.source==='supplied'&&
  supplied.rollback_gate.status==='VERIFIED'&&supplied.rollback_gate.verified===true&&
  supplied.manual_rollback?.status==='PASS'&&supplied.manual_rollback.matches_baseline===true&&
  supplied.manual_rollback.residual_objects.length===0&&
  ['baseline','proposal','rollback'].every(k=>supplied.change_report.sha256[k]===generated.change_report.sha256[k]));
 return {...result,alternative:'PASS'};
}
function comparisonButton(detail,row){
 const platform=row.reviewAction==='platform';
 const button=element('button',platform?'Replay setting offline':'Compare module sets offline');
 button.type='button';
 const result=element('p','');
 result.role='status';
 button.onclick=async()=>{
  button.disabled=true;
  result.textContent=platform?'Checking the original setting and recovery options…':'Testing the same declaration with both lab baselines…';
  let worker;
  try{
   worker=new Worker('/offline-worker.js');
   const compare=platform?comparePlatform:compareProvisioning;
   const {alternative}=await compare(row,data=>new Promise((resolve,reject)=>{
    const timer=setTimeout(reject,10000);
    worker.onmessage=e=>{clearTimeout(timer);resolve(e.data)};
    worker.onerror=()=>{clearTimeout(timer);reject()};
    worker.postMessage(data);
   }));
   if(platform){
    const explanation={
     PASS:'Generated and supplied undo both restored the example with the explicit prior values. Confirm those values on your target.',
     OMIT:'SSLO is already nominal in the second example. Omit this step and verify the remaining plan.',
     BLOCKED:'First use of SSLO remains blocked. Setting the level back to none left a configuration entry in the lab.'
    };
    result.textContent='Original remains under review. '+explanation[alternative]+' Synthetic replay only. No device was contacted.';
   }else result.textContent='Original '+row.modules+' remains under review. Offline rollback passed with '+row.recoveryControl.modules+' only. Both baselines are synthetic. No device was contacted.';
  }catch{
   result.textContent='Comparison unverified. Use localhost or HTTPS and check the offline worker. Keep the original on hold.';
  }finally{worker?.terminate();button.disabled=false}
 };
 detail.append(button,result);
}
// Displays administrator instructions only. The browser never opens the
// controller journal, handles a passphrase or changes the recovery policy.
function journalRecovery(reviews){
 const actions=element('div','');
 actions.className='actions';
 const toggle=element('button','Journal recovery');
 toggle.type='button';
 const guide=element('section','');
 guide.id='journalRecoveryGuide';
 guide.hidden=true;
 guide.setAttribute('aria-label','Journal recovery guide');
 toggle.setAttribute('aria-controls',guide.id);
 toggle.setAttribute('aria-expanded','false');
 toggle.onclick=()=>{
  guide.hidden=!guide.hidden;
  toggle.setAttribute('aria-expanded',String(!guide.hidden));
 };
 actions.append(reviews,toggle);
 const label=element('label','View recovery instructions');
 const mode=element('select','');
 mode.add(new Option('Standalone (default)','standalone'));
 mode.add(new Option('Enterprise (optional)','enterprise'));
 label.append(mode);
 const instructions=element('div','');
 instructions.setAttribute('aria-live','polite');
 const render=()=>{
  if(mode.value==='enterprise'){
   instructions.replaceChildren(
    element('p','Use enterprise recovery when your organization requires separate approval and control of management access.'),
    element('p','An independent administrator configures the approval service and management lock. Keep signing keys with that administrator. Confirm the trust policy and review each incident through the approved process.'));
  }else{
   instructions.replaceChildren(
    element('p','Keep an encrypted backup of the local execution journal. No separate approval host is required. Offline configuration checks work without a journal.'),
    element('p','An administrator runs these templates from the Studio folder on Linux or WSL with Node.js 24. Stop the journal writer first. Use absolute paths, private directories (0700), a source file you own (0600) and new destinations outside the active state directory.'),
    element('h4','Test recovery on this computer'),
    element('code','node scripts/rc88-local-recovery.mjs drill /absolute/private/journal.sqlite'),
    element('p','This temporary exercise checks an encrypted round trip in memory. It leaves no backup. To keep a copy, follow both steps below.'),
    element('p','Pipe one passphrase line (16–1024 bytes) through standard input only. Keep it out of Studio and command arguments.'),
    element('h4','1. Back up the journal'),
    element('code','node scripts/rc88-local-recovery.mjs backup /absolute/private/journal.sqlite /absolute/private/copy.enc'),
    element('p','Save the encryptedSha256 value returned by the backup separately from the encrypted file. Protect the passphrase.'),
    element('h4','2. Restore a separate copy for review'),
    element('code','node scripts/rc88-local-recovery.mjs restore /absolute/private/copy.enc /absolute/private/new-review.sqlite ENCRYPTED_SHA256'),
    element('p','Replace ENCRYPTED_SHA256 with the saved digest and supply the same passphrase. Protect the restored SQLite file as plaintext. Compare the event and hold counts with the backup. Leave the active journal untouched.'));
  }
 };
 mode.onchange=render;
 render();
 guide.append(label,
  element('p','This guide does not change settings or check live systems. Restoring a journal cannot recover lost keys, clear existing holds or enable device writes.'),
  instructions);
 const incidents=element('section','');
 incidents.id='incidentReviewGuide';
 incidents.hidden=true;
 incidents.setAttribute('aria-label','Sandbox incident review');
 const inspect=element('button','Review sandbox holds');
 inspect.type='button';
 inspect.setAttribute('aria-controls',incidents.id);
 inspect.setAttribute('aria-expanded','false');
 inspect.onclick=()=>{
  incidents.hidden=!incidents.hidden;
  inspect.setAttribute('aria-expanded',String(!incidents.hidden));
 };
 actions.append(inspect);
 incidents.append(
  element('h3','Requalify the sandbox pair'),
  element('p','27 December 2026 · The two enrolled VEs committed and reversed the test pool priority change. The scoped sandbox recovery passed. Two older incidents remain unresolved for production. See Release readiness for HA traffic results.'),
  element('h4','Earlier checks'),
  element('p','26 December 2026 · One Studio operator ran nine validation-only transactions on each VE. MCPD accepted all 18. Both current checkpoints matched afterward. No transaction was committed. The older APM + LTM baseline still differs.'),
  element('p','One Studio operator can run the sandbox checks. Use --requalify with the enrolled pair and its encrypted checkpoint. The enterprise approval service is optional. A successful dry run covers only the tested commands.'),
  element('p','Studio keeps a separate recovery draft for each VE when you prepare the pair. Open Release readiness in the connected app to check for both drafts. A draft describes how to undo a future change. A recovery draft cannot prove an earlier rollback or block other management sessions.'),
  element('p','Recorded in RC.88 on 23 December 2026 at 21:08 UTC. Both VE baselines stayed stable. Studio verified four encrypted file copies. Both incidents remain open.'),
  element('p','24 December 2026 · Both isolated copies booted and MCPD loaded the ASM + LTM and APM + LTM configurations. Both copies reported invalid licenses. Keep both holds until licensed recovery, service and rollback checks pass.'),
  element('p','Current status unknown — This browser cannot inspect the controller or the VEs. On the original Linux or WSL controller, run the status check from the Studio folder as the journal owner.'),
  element('code','node scripts/rc88-requalify.mjs check'),
  element('p','Check the evidence for each step in order. Stop at the first missing or conflicting result. Opening a step does not complete it.'));
 const steps=[
  ['Preserve both unresolved records',
   'Keep the original journal, archive and both quarantines. Run the local incident check on the original controller. The operator workflow preserves the history and both holds.',
   'node scripts/rc88-incidents.mjs check'],
  ['Capture a fresh baseline for both VEs',
   'Confirm both device identities, TMOS build and provisioned modules. Studio checked 55 object families and four settings on each VE for the 1,999 existing reviews. Use --read-reviews to repeat the check against the encrypted checkpoint and investigate any drift. Visibility alone cannot prove rollback.'],
  ['Protect and test both device backups',
   'On 26 December 2026, Studio matched both encrypted disk images to the VEs and checked their boot signatures. Run --verify-recovery on the controller to repeat the disk and checkpoint checks. Step 3 still needs a licensed restore and service checks. A journal backup alone cannot restore a device.'],
  ['Run a controlled sandbox change',
   'Use the enrolled Studio operator, exclusive management access and a validated recovery plan for the exact trial. The local lock ends after the check. Capture the actual change and service response through MCP. The drill below uses simulated responses in memory and contacts no device.',
   'node scripts/rc88-requalify.mjs drill'],
  ['Verify rollback with real MCPD',
   'During the approved trial, verify that MCPD applies the inverse on each affected VE. Record the result for every operation. A dry run or verify-merge cannot prove rollback. Stop and preserve evidence on partial failure.'],
  ['Match configuration and service to the baseline',
   'Read back both configurations, compare all affected objects and check for residual changes. Repeat the original traffic and service tests on both VEs. Require matching results and resolve every discrepancy.'],
  ['Confirm sandbox eligibility',
   'Check the completed trial and current eligibility for the exact pair and profile. Until confirmed, keep the sandbox on hold. Sandbox eligibility cannot authorize production deployment.']
 ];
 for(const [index,[title,description,command]] of steps.entries()){
  const detail=element('details','');
  detail.open=index===0;
  detail.append(element('summary',(index+1)+'. '+title),element('p',description));
  if(command)detail.append(element('code',command));
  incidents.append(detail);
 }
 return [actions,guide,incidents];
}

// Preserve the recorded stage of failure. A parser rejection is not an
// MCPD decision, and the offline verdict does not override either result.
const dispositions=[
 ['MCPD_REJECTED','MCPD rejection','Check the appliance error code, referenced objects and module dependencies. Compare the recorded correction on the same profile.'],
 ['SYNTAX_REJECTED','Syntax rejection','Correct the declaration syntax before checking object compatibility.'],
 ['INPUT_REJECTED','Input rejection','Check field types, allowed values and ranges before resubmitting.'],
 ['MONITOR_WARNING','Monitor warning','Check the monitor interval and timeout. Confirm failure detection and recovery with traffic.'],
 ['APM_LOG_WARNING','APM logging warning','Specify a log setting and confirm that the access profile sends the expected events.'],
 ['INCONCLUSIVE','Inconclusive result','Keep this case on hold. Obtain a conclusive result on an isolated VE before relying on it.']
];
function verdictGuide(panel,results){
 const counts=dispositions.map(([status])=>results.filter(r=>r.status===status).length);
 const [mcpd,syntax,input,monitor,logging,unknown]=counts;
 panel.replaceChildren(element('summary','Recorded outcomes · '+(mcpd+syntax+input)+' rejected · '+
  (monitor+logging)+(monitor+logging===1?' warning':' warnings')+' · '+unknown+' inconclusive'),
  element('p','Counts follow the filters above. Use Outcome to inspect each group. Syntax and input errors can stop a request before MCPD evaluates it.'));
 for(const [i,[,label,advice]] of dispositions.entries()){
  if(counts[i])panel.append(element('p',label+' · '+counts[i]+' — '+advice));
 }
 panel.append(element('p','No exact match means the lab record cannot establish a verdict for your change. Compare the TMOS build, provisioned modules, declaration and replay baseline. Keep the change on hold until verified.'));
}

// Reviewed against scripts/rc91-traffic-coverage.mjs. Keep this archive
// independent of MCPD filters, proposal matching and all recovery decisions.
export function trafficEvidence(){
 const panel=element('details','');
 panel.id='vTraffic';
 panel.setAttribute('data-traffic-sha256','11439e24acf3c12dd42e4163e4e5bb71d375d1b3d4cc3924e87555ba613bd879');
 panel.append(element('summary','Recorded TMM traffic · 31 lab records'),
  element('p','MCPD checks configuration. These separate lab probes measured traffic through TMM. No record links a complete starting configuration and change to a paired RC.91 check. These samples cannot verify your draft, rollback or deployment.'),
  element('p','12 files · 20 expected outcomes, 7 recoveries after faults, 1 failure, 1 diagnostic run, 1 interruption and 1 quarantine. Expected outcomes include intentional blocks. Repeat runs and individual fleet members count separately.'),
  element('p','The filters below apply to configuration checks only. Select a service to inspect its measurements and source.'));
 const build='TMOS 17.5.1.6 build 0.0.25';
 function service(file,count,version,title,...observations){
  const detail=element('details','');
  const source='test/'+file+'.json';
  detail.setAttribute('data-traffic-source',source);
  detail.append(element('summary',title),...observations.map(t=>element('p',t)),
   element('small',source+' · '+count+(count===1?' record':' records')+' · '+(version??'Build absent from this file')));
  panel.append(detail);
 }
 service('rc29-traffic',2,build,'LTM · HTTP monitor outage',
  'In each standalone run, all 8 requests reached origin B while A was down. Both origins served traffic again after recovery. Provisioning ASM or APM alongside LTM did not exercise their policies.',
  'RC.91 matched one HTTP fixture by command hash. Both VEs accepted the same 8 creation commands. Both rejected the separate 16-command batch combining setup and cleanup with MCPD code 01070061:3. These checks used validation only. No changes were committed.',
  'The RC.29 file lacks the full starting configuration. RC.91 sent no HTTP requests and did not test removal from a committed service. See test/rc91-ve-http.json for the separate command results.');
 service('rc30-ltm-traffic',3,null,'LTM · FastHTTP and source persistence',
  'FastHTTP served 24 requests without persistence. In a separate persistence test both sources initially used one origin for 24 requests. The four-source repeat kept each source on one origin across 48 requests and used both origins.');
 service('rc32-traffic',4,null,'LTM · IPv4 and IPv6 priority, including a failed recovery',
  'IPv4 and IPv6 each sent 8 requests to B during an outage. The first IPv6 recovery failed at 18 seconds with 6 replies from A and 2 from B. A timing probe showed mixed traffic during recovery. The repeat ended with two rounds of 8 replies from A.');
 service('rc30-combined-traffic',2,null,'DNS and DNS + LTM · Resolution and cookie affinity',
  'DNS alone and DNS with LTM each returned 8 A answers over UDP and TCP. The combined run served 24 HTTPS requests including cookie replays. The client did not check certificate trust.');
 service('rc41-sites',1,build,'DNS · Monitored site failover',
  'After correcting the pool and probe setup, DNS returned 8 answers for the primary site, 8 for the alternate during the outage and 8 for the primary after recovery.');
 service('rc30-asm-traffic',1,null,'ASM + LTM · WAF block with HTTP 200',
  'The origin saw both GET controls. ASM blocked QATEST between them. The block page returned HTTP 200, so the status code alone could not distinguish the block.');
 service('rc30-firewall-traffic',2,null,'AFM and AFM + LTM · Source filtering',
  'AFM allowed 3 probes from one source and blocked all 3 from the other. The LTM listener showed the same split for 2 HTTP requests per source. Both sources received replies before and after filtering.');
 service('rc42-enforcement',1,build,'AFM + ASM + DNS + LTM · Staged and enforced policies',
  'The restricted source received 3 replies before enforcement, 3 while staged, none while enforced and 3 after removal. Each phase recorded 3 allowed replies, 8 DNS answers and 1 WAF block.');
 service('rc49-traffic',2,build,'LTM · Priority change and HTTP 503 recovery',
  'Startup traffic was mixed. After convergence, a priority change sent 16 requests to B. A separate fault trial returned 16 HTTP 503 responses. Both trials ended with 16 healthy responses from A.');
 service('rc50-live',7,build,'LTM · Standalone and canary recovery',
  'The normal standalone, canary and follower runs each returned 16 replies from A, then B, then A. The standalone fault and follower fault each returned 16 HTTP 503 responses. The healthy canary also reverted during the follower fault. The disconnect trial retained only baseline and restored probes.');
 service('rc51-live',1,build,'LTM + HA · Planned handoff',
  '16 requests reached A before the change. B served 16 after the change and another 16 after handoff. A served 16 after restoration. Fresh requests cannot demonstrate established session continuity.');
 service('rc52-live',5,build,'LTM + HA · Interrupted failover and controller quarantine',
  'During the active guest pause, 5 of 32 requests failed and 27 reached B. Both peers briefly reported active on resume. The test did not establish seamless failover.',
  'In separate standalone trials, two interrupted sessions each returned 16 replies from A after recovery. The control and controller crash runs each returned 16 replies per phase from A, then B, then A. The crash run ended in quarantine despite the healthy replies.');
 return panel;
}

export function dashboard(root,data,openReview){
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
 const state=menu('Outcome',['All cases','Accepted under review','Verified rollback','Rejected','Warning or inconclusive','Structural match only','No structural replay','Synthetic checkpoint match','Checkpoint under review',...dispositions.map(([,label])=>label)]);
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
 list.setAttribute('data-qualification-results','');
 const info=element('p','');
 info.setAttribute('role','status');
 const guide=element('details','');
 const reset=element('button','Clear evidence filters');
 reset.type='button';
 reset.onclick=()=>{
  for(const input of [scope,state,recovery,actionFilter])input.selectedIndex=0;
  query.value='';
  render();
 };
 const more=element('button','Show more');
 const catalog=element('details','');
 catalog.append(element('summary',topics+' help topics · candidate fields by TMSH namespace'),
  element('p',Object.entries(fields).map(([k,n])=>k+' '+n).join(' · ')));
 const ve=rows.filter(r=>r.status==='ACCEPTED'&&!r.sources.every(s=>s[0]==='VCMP'));
 const passed=ve.filter(verifiedRollback).length;
 const pairSummary=element('p','');
 pairSummary.setAttribute('data-pair-summary','true');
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
  element('p','VE scope · '+passed+' of '+ve.length+' accepted cases passed strict offline rollback. '+(ve.length-passed)+(ve.length-passed===1?' needs':' need')+' review. Hardware is excluded.'),
  pairSummary,...journalRecovery(reviews),trafficEvidence(),
  element('p','Recorded lab evidence only. Counts use distinct inputs per build and provisioning. A native acceptance can still require offline review. No deployment authorization.'),
  filter,stats,info,reset,guide,catalog,list,more);
 let results=[],shown=0;
 function append(){
  for(const r of results.slice(shown,shown+25)){
   const detail=element('details','');
   detail.append(element('summary',r.sources[0][2]+' · '+r.status+' / '+(r.verdict==='PASS'&&!verifiedRollback(r)?'REVIEW':r.verdict??'No replay')),
    element('p','TMOS '+r.version+' build '+r.build+' · '+r.modules+' · '+(verifiedRollback(r)?'Offline rollback verified':'Offline rollback unverified')));
   const reason=dispositions.find(([status])=>status===r.status);
   if(reason)detail.append(element('p',reason[2]));
   if(r.sources.every(s=>s[0]==='VCMP'))detail.append(element('p','Hardware only. Declaration acceptance does not establish guest support on Virtual Edition.'));
   const held=r.status==='ACCEPTED'&&r.verdict==='REVIEW'&&r.rollback===0;
   if(held&&r.reviewAction!=='hardware'&&openReview){
    const edit=element('button','Open this offline review');
    edit.type='button';
    edit.dataset.reviewSource=r.sources[0][1];
    edit.onclick=async()=>{
     edit.disabled=true;
     try{await openReview(edit.dataset.reviewSource)}
     catch{edit.textContent='Unable to open this case. Retry offline review';}
     finally{edit.disabled=false}
    };
    detail.append(edit);
   }
   const fix=r.correction;
   const target=held&&r.reviewAction==='alternative'?linkedCase(rows,r,r.modules,fix?.reference):null;
   const alternative=verifiedRollback(target)&&serviceAdvice(r,target);
   if(held&&r.reviewAction==='alternative'&&!alternative)
    detail.append(element('p','Alternative or rollback evidence is incomplete. Verify the original declaration and recovery plan again.'));
   if(held&&mergeEvidence(r,r.validation87)){
    const evidence=r.validation87;
    detail.append(element('strong','RC.87 recorded merge check'),
     ...(evidence.original?[element('p','Historical case '+evidence.original+' on '+r.modules+'.')]:[]),
     element('p','MCPD accepted the '+(evidence.template?'template with a temporary lab value':'lab declaration')+
      ' on '+evidence.profiles.map(v=>v.toUpperCase().replaceAll(',',' + ')).join(' and ')+'. '+
      (evidence.matching?'The original module mix was included.':'The original module mix was unavailable.')+
      (evidence.template?' Customer credentials were not tested.':'')+
      ' This check did not apply the change or prove restoration.'));
   }
   if(held&&r.reviewAction!=='hardware'&&mergeEvidence(r,r.validation88)&&Number.isFinite(Date.parse(r.validation88.recordedAt))){
    const v=r.validation88;
    detail.append(element('strong','RC.88 VE validation'),
     element('p',new Date(v.recordedAt).toLocaleString()+' · MCPD accepted '+(v.template?'a temporary credential template':'this declaration')+
      ' in a merge dry run on '+v.profiles.map(m=>m.toUpperCase().replaceAll(',',' + ')).join(' and ')+'. '+
      (v.matching?'Original provisioning included.':'Different provisioning only. Keep this case on hold.')+
      ' No commit or service test was performed.'));
    if(alternative&&v.alternative){
     const a=v.alternative;
     const routing=a.flow==='UNRESOLVED_POLICY'?'The routing model could not establish a WAF decision.':
      a.flow!=='POOL'?'The modeled route is unconfirmed.':
      a.counters?'The model found a pool. Rate enforcement requires live counters.':
      'The model found a pool. Check actual health transitions and traffic.';
     detail.append(element('strong','Alternative service checks'),
      element('p',routing+' '+(a.recordedRemoval===true&&recoveryMethod(target)==='live'?'Earlier VE testing confirmed object removal on '+target.modules+'.':'No exact object removal receipt is available.')+
       ' No matching live traffic receipt was found.'),element('p',alternative));
    }
   }
   appendReview(detail,r,rows);
   if(r.findings.length)detail.append(element('p',r.findings.join(' · ')));
   if(alternative){
     const rollback=element('details','');
     rollback.append(element('summary','View alternative rollback'),
      element('p','This inverse deletes objects created by the lab example. Do not use it if any object already existed or the change stopped partway. Recheck the actual baseline and the applied steps.'),
      element('pre',fix.undo));
     detail.append(element('strong','Verified alternative'),element('p',fix.reason),
      element('p','Original setting'),element('code',fix.before),
      element('p','Alternative setting'),element('code',fix.after),
      element('p','Earlier case '+fix.reference+' passed MCPD merge validation on '+target.modules+' and strict offline rollback. The original remains under review.'),
      rollback);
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
    'The modeled object structure matched the synthetic baseline after replay. Strict rollback remains unverified. Keep this change on hold.':
    'No command inverse was replayed offline for this object type. Capture the original state and verify a recovery plan on a trusted lab.'));
   for(const reason of r.guidance)detail.append(element('p',reason));
   if(r.hiddenNamespace&&comparison(r,rows)){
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
   if(r.reviewAction==='platform'&&r.platformExample){
    detail.append(element('strong','Proposed setting'),element('pre',r.platformExample.change));
    comparisonButton(detail,r);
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
    const corrected=linkedCase(rows,r,fix.modules,fix.target);
    if(fix.target&&(!corrected||fix.sameContext!==(corrected.modules===r.modules))){
     detail.append(element('p','Correction evidence is missing or inconsistent. Keep this case under review.'));
     continue;
    }
    const title=fix.kind==='DISCARDED'?'Validated transaction, then discarded':
     fix.kind==='LIVE_ONLY'?'Live workspace alternative only':
     fix.sameContext?'Correction accepted under matching conditions':'Correction accepted under different conditions';
    detail.append(element('strong',title),element('p',fix.reason),element('p',fix.reference));
    if(fix.target){
     detail.append(element('p',fix.modules+' / '+(fix.rollback===true&&verifiedRollback(corrected)?'Offline rollback verified':'Offline rollback requires review')));
     const action=element('button','View corrected case');
     action.type='button';
     action.onclick=()=>{
      const summary=element('p',[corrected.sources[0][2],corrected.version,corrected.build,corrected.status,corrected.verdict,...corrected.guidance].join(' / '));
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
  const disposition=dispositions.find(([,label])=>label===state.value);
  const method=[null,'live','transaction','unchanged','verify-only','hidden','matched','residue'][recovery.selectedIndex];
  const action=actions.get(actionFilter.value);
  results=rows.filter(r=>(!action||r.reviewAction===action)&&(!method||(method==='hidden'?!!r.hiddenNamespace:(r.platformExercise?.outcome??recoveryMethod(r))===method))&&(!platform.selectedIndex||
    r.sources.every(s=>s[0]==='VCMP')===(platform.selectedIndex===2))&&(!scope.selectedIndex||r.sources.some(s=>s[0]===scope.value))&&
   (disposition?r.status===disposition[0]:[true,r.status==='ACCEPTED'&&!verifiedRollback(r),verifiedRollback(r),r.status.endsWith('REJECTED'),
    r.status.endsWith('WARNING')||r.status==='INCONCLUSIVE',r.structural===true,r.structural===false,
    !!r.checkpoint,!!r.checkpoint&&r.verdict==='REVIEW'][state.selectedIndex])&&
   (!term||JSON.stringify(r).toLowerCase().includes(term)));
  stats.replaceChildren();
  for(const [name,test] of [['Native accepts',r=>r.status==='ACCEPTED'],['Offline rollback',verifiedRollback],
   ['Accepted under review',r=>r.status==='ACCEPTED'&&!verifiedRollback(r)],['Rejected',r=>r.status.endsWith('REJECTED')]]){
   const box=element('div',name);
   box.prepend(element('strong',String(results.filter(test).length)));
   stats.append(box);
  }
  verdictGuide(guide,results);
  guide.hidden=!results.length;
  reset.hidden=!!results.length;
  list.replaceChildren();
  shown=0;
  append();
  if(!results.length)info.textContent+=' · No matching records in this platform scope. Clear the filters or change the platform. An empty search gives no appliance verdict.';
 }
 filter.oninput=render;
 more.onclick=append;
 render();
}
