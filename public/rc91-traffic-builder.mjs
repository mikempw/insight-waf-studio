// A fixed priority change has three distinct checks. Only the original strict
// transaction owns the rollback verdict. Historical observations are input to
// a separate trace and never attached to a customer proposal.
import {priorityEdit,priorityVectors} from './rc91-priority-vectors.mjs';
import {pairedEdit} from './rc91-tmsh.mjs';

const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
const phases=['before','after','rollback'];
const members=['/Common/qa_backend_a:8443','/Common/qa_backend_b:8443'];
const titles=['Before','Priority raised','After undo'];
const staged=['setup','edit','inverse'];
const stagedTitles=['Setup','Setup + edit','Setup + edit + undo'];

export function mountTrafficBuilder(root,{pending,apply}){
 const row=priorityEdit(),scenario=el('select'),choice=el('label','Recorded request');
 scenario.id='vPriorityScenario';
 scenario.add(new Option('Normal · GET /','normal'));
 scenario.add(new Option('Fault · GET /rc49-health','fault'));
 choice.append(scenario);
 const details=el('details'),button=el('button','Compare offline'),error=el('p');
 button.type='button';button.id='vPriorityRun';
 error.setAttribute('role','alert');
 details.append(el('summary','Preview the synthetic service and undo'),el('pre',row.base),el('strong','Supplied undo'),el('pre',row.rollback));
 root.replaceChildren(el('p','Raise member B from priority 5 to 15, above member A at 10. Compare the predicted member with the RC.49 HTTP replies, then check the undo.'),
  choice,el('pre',row.change),details,el('p','Runs locally. The starting inventory and client address are synthetic. No requests are sent.'),button,error);
 scenario.onchange=()=>{error.textContent='';pending()};
 button.onclick=async()=>{
  if(button.disabled||!['normal','fault'].includes(scenario.value))return;
  error.textContent='';button.disabled=true;
  try{await apply(row,scenario.value)}
  catch{error.textContent='Could not load the traffic comparison. Check the local example and try again.'}
  finally{button.disabled=false}
 };
}

async function digest(text){
 const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));
 return Array.from(new Uint8Array(bytes),n=>n.toString(16).padStart(2,'0')).join('');
}
function bound(tx,hashes){
 const sha=tx?.change_report?.sha256;
 return tx?.strict===true&&tx.mode==='transaction'&&tx.applied===false&&tx.native_verified===false&&
  tx.target_version==='17.5.1.6'&&tx.cancelled===false&&tx.forward_status==='PASS'&&
  tx.rollback_gate?.source==='supplied'&&sha?.network===null&&
  sha.baseline===hashes[0]&&sha.proposal===hashes[1]&&sha.rollback===hashes[2];
}
function restored(tx){
 const report=tx.change_report,m=tx.manual_rollback;
 const gate=g=>g?.source==='supplied'&&g.status==='VERIFIED'&&g.required===true&&g.verified===true;
 return gate(tx.rollback_gate)&&gate(report.rollback?.gate)&&tx.status==='PASS'&&report.status==='PASS'&&
  tx.finding_count===0&&tx.findings?.length===0&&report.coverage_gaps===0&&report.rollback.manual==='PASS'&&
  report.rollback.residual_count===0&&m?.status==='PASS'&&m.matches_baseline===true&&
  m.coverage?.gap_count===0&&m.residual_objects?.length===0&&m.steps?.length===1&&
  m.steps[0].action==='modify'&&m.steps[0].object==='ltm pool /Common/qa_origin'&&m.steps[0].status==='STAGED';
}

// Cross-check the trace against the pinned RC.49 samples. The last two
// rounds may agree on a backend even when every response is a 503.
function comparePhase(phase,path,rounds,index,fault){
 const expected=index===1?1:0,member=members[expected],priority=path?.priority;
 const count=index===0?5:2,group=index===1?15:10;
 if(path?.virtual!=='/Common/qa_vip'||path.pool!=='/Common/qa_origin'||path.outcome!=='POOL'||
    path.members?.length!==2||path.members.some((m,i)=>m.member!==members[i]||
     m.admin_disabled!==false||m.priority_active!==(i===expected)||m.priority_group!==(i===0?10:index===1?15:5))||
    priority?.status!=='MODELED'||priority.native_verified!==false||priority.min_active_members!==1||
    priority.active_count!==1||priority.active_members?.length!==1||priority.active_members[0]!==member||
    priority.active_groups?.length!==1||priority.active_groups[0]!==group||priority.threshold_met!==true||
    phase?.expected_members?.length!==1||phase.expected_members[0]!==member||
    phase.status!=='STABLE'||phase.stable!==true||phase.final_2xx!==(index!==1||!fault)||
    phase.all_matched!==(index!==0)||phase.all_2xx!==(!fault||index===2)||
    !Array.isArray(rounds)||rounds.length!==count||phase.rounds?.length!==count)return null;
 const batches=[];
 for(const [i,round] of rounds.entries()){
  if(!Array.isArray(round)||round.length!==8)return null;
  let a=0;
  for(const sample of round){
   if(sample.member===members[0]&&sample.status===200)a++;
   else if(sample.member!==members[1]||sample.status!==(fault?503:200))return null;
  }
  const b=8-a,matched=expected?b:a,success=fault?a:8,result=phase.rounds[i];
  if(result?.samples!==8||result.matched!==matched||result.unexpected!==8-matched||
     result.unknown!==0||result.success!==success||
     (result.http_statuses?.['200']??0)!==success||(result.http_statuses?.['503']??0)!==8-success||
     Object.keys(result.http_statuses).some(key=>!['200','503'].includes(key))||
     (i>=count-2?matched!==8:!a||!b))return null;
  batches.push({a,b});
 }
 return {member:expected?'B':'A',group,batches};
}

function replyCounts(rounds,fault){
 const a=rounds.reduce((total,r)=>total+r.a,0),b=rounds.length*8-a;
 return [a&&'A · '+a+' HTTP 200',b&&'B · '+b+' HTTP '+(fault?'503':'200')].filter(Boolean).join(' / ');
}
function renderTraffic(phases,fault,stages){
 const panel=el('section');
 panel.id='vPriorityReview';panel.className='siteDiagram';
 const summary=el('p',fault?
  'Recorded failure · B returned HTTP 503 for all 16 requests after the change. The undo returned traffic to A in this recording. Check B’s response to /rc49-health before raising its priority.':
  'The last 16 replies in each phase matched the modeled member and returned HTTP 200. Startup included both members.');
 summary.className=fault?'failed':'siteWarning';
 panel.append(el('strong','RC.49 · '+(fault?'Fault · GET /rc49-health':'Normal · GET /')),summary,
  el('p','Recorded on one ASM + LTM VE, TMOS 17.5.1.6 build 0.0.25. Capture time unavailable. Each modeled priority assumes healthy members.'));
 const list=el('ul'),detail=el('details'),rounds=el('ol');
 detail.append(el('summary','All 9 rounds · 8 replies each'));
 for(const [i,{member,group,batches}] of phases.entries()){
  const card=el('li');
  card.append(el('strong',titles[i]),el('span','Modeled · '+member+' at priority '+group));
  if(!i)card.append(el('span','Mixed startup · '+replyCounts(batches.slice(0,3),fault)));
  card.append(el('b','Last two rounds · '+replyCounts(batches.slice(-2),fault)));
  list.append(card);
  for(const batch of batches)rounds.append(el('li',titles[i]+' · '+replyCounts([batch],fault)));
 }
 detail.append(rounds);
 panel.append(list,detail,el('p','These samples cannot establish current reachability, convergence time, live recovery or deployment approval.'));
 const results=el('details'),checks=el('ol');
 results.id='vPriorityChecks';
 results.open=stages.some(r=>r?.bucket!=='A');
 results.append(el('summary','RC.91 · Separate TMSH checks on two VEs'));
 const capture=stages[0]?.recordedAt;
 if(!capture||stages.some(r=>r?.recordedAt!==capture)){
  results.append(el('p','Paired command results unavailable. Hold this example for review. The historical HTTP samples are independent.'));
  panel.append(results);
  return panel;
 }
 results.append(el('p',capture.slice(0,10)+' UTC · TMOS 17.5.1.6 build 0.0.25. Each transaction starts with setup. The VEs validated and discarded commands without sending traffic. A combined undo does not prove separate recovery.'));
 const names=['ASM + LTM','APM + LTM'];
 for(const [i,record] of stages.entries()){
  const row=el('li');
  row.append(el('strong',stagedTitles[i]));
  for(const [j,r] of record.observations.entries())
   row.append(el('p',names[j]+' · '+(r.bucket==='A'?'Accepted':r.bucket==='R'?'Rejected · '+r.code:'Unconfirmed')));
  checks.append(row);
 }
 results.append(checks);
 panel.append(results);
 return panel;
}

export async function trafficComparison(scenario,tx,base,proposal,undo,inspectFlow){
 const row=priorityEdit();
 if(!['normal','fault'].includes(scenario)||row.base!==base||row.change!==proposal||row.rollback!==undo)return null;
 const hashes=await Promise.all([base,proposal,undo].map(digest));
 if(!bound(tx,hashes)||!restored(tx))return null;
 const {priorityReplay}=await import('./rc91-priority-evidence.mjs');
 const recording=await priorityReplay(scenario),fault=scenario==='fault';
 const request={...row.request,uri:fault?'/rc49-health':'/'};
 if(!recording||recording.base!==base||recording.change!==proposal||recording.rollback!==undo||
    recording.scenario!==scenario||recording.trafficVerified!==false||recording.deploymentEnabled!==false||
    recording.rollbackVerified!==false||recording.build!=='17.5.1.6/0.0.25'||recording.modules!=='asm,ltm'||
    recording.outcome!==(fault?'RECOVERED_HTTP_503':'REHEARSED')||
    recording.recordedAt!==null||Object.entries(request).some(([k,v])=>recording.request?.[k]!==v))return null;
 const {observations}=recording;
 const trace=await inspectFlow(JSON.stringify({...request,observations}));
 const f=trace?.flow,q=f?.request,obs=f?.observations;
 if(!bound(trace,hashes)||!restored(trace)||!q||f.status!=='CHANGED'||q.source!==request.source||q.destination!==request.destination||
    q.protocol!==request.protocol||q.port!==request.port||q.vlan!==request.vlan||q.path!==request.uri||
    q.route_domain!==0||q.hostname!==''||q.query_supplied!==false||q.sni!==undefined||q.source_port!==undefined||
    q.down!==undefined||f.review!==true||f.rollback?.matches_modeled_path!==true||
    obs?.native_verified!==false||obs.traffic_verified!==false||obs.committed_recovery!==false||
    obs.deployment_enabled!==false)return null;
 const paths=[f.before,f.after,f.rollback.trace];
 const compared=phases.map((key,i)=>comparePhase(obs[key],paths[i],observations[key],i,fault));
 if(compared.some(v=>!v))return null;
 const vectors=priorityVectors();
 const stages=await Promise.all(staged.map(async suffix=>{
  const id='four-http-'+suffix,vector=vectors.find(r=>r.id===id);
  const record=await pairedEdit(vector.commands.join('\n'));
  if(!record?.edit||record.id!==id||record.validationOnly!==true||record.unchanged!==true||
     record.rollbackVerified!==false||record.nativeVerified!==false||record.deploymentEnabled!==false||
     record.observations?.length!==2)return null;
  return record;
 }));
 const hold=fault||stages.some(r=>r?.bucket!=='A'||!r.recordedAt||r.recordedAt!==stages[0]?.recordedAt);
 return {verified:true,failed:fault,hold,panel:renderTraffic(compared,fault,stages)};
}
