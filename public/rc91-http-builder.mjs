// The RC.29 traffic log covers one pair of command arrays. RC.91 checked
// individual command sequences independently, without committing any of them.
import {labBase} from './rc91-tmsh.mjs';
import {dual,dualUndo,httpVectors} from './rc91-http-vectors.mjs';
import {affinityDraft,affinityLookup,affinityTrace,affinityHistory,affinityComparisons} from './rc91-affinity-builder.mjs';
import {dualDraft,dualLookup,dualTitle,priorityTrace,priorityHistory} from './rc91-dual-builder.mjs';

const binding='146e074fa8213b57d80887d82aa1936c286a213cd5e24c5b71c53f9c80401499';
const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
const vectors=httpVectors();
const proposal=dual.join('\n');
const drafts=new Map(vectors.filter(row=>row.id==='combined'||row.id.startsWith('omit-')).map(({id,commands})=>{
 const inverse=commands.slice(dual.length);
 const omitted=dualUndo.find(command=>!inverse.includes(command));
 return [id,Object.freeze({id,baseline:labBase,proposal,undo:inverse.join('\n'),omitted})];
}));
export function httpDraft(id){return drafts.get(id)??affinityDraft(id)??dualDraft(id)}
export const httpRequest=Object.freeze({source:'198.18.77.4',destination:'198.18.77.3',port:80,protocol:'tcp',
 vlan:'/Common/qa_client',down:Object.freeze(['/Common/qa_backend_a:8443'])});
export function httpFlowRequest(id){
 return dualDraft(id)?.request??(affinityDraft(id)?{...httpRequest,down:[]}:httpRequest);
}

async function hash(text){
 const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));
 return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}
async function lookup(draft,hashes){
 // Bind the Studio exercise to a stable synthetic inventory. The running
 // configuration from the historical traffic run was not retained.
 if(hashes.baseline!=='bf804123fb98c644800f904fc8fd40f9c136a96704d60bad57832e0aeee8ac2f')return null;
 if(draft.affinity)return affinityLookup(draft,hashes);
 if(draft.priority)return dualLookup(draft,hashes);
 const {default:data}=await import('./rc91-http-data.mjs');
 // Check the same immutable bytes we consume, including the archive counters.
 const encoded=JSON.stringify(data);
 if(await hash(encoded)!==binding)return null;
 const record=JSON.parse(encoded);
 if(record.vectorDigest!==await hash(JSON.stringify(vectors))||record.validationOnly!==true||
   record.unchanged!==true||record.status!=='HOLD'||record.deploymentEnabled!==false||
   record.rollbackVerified!==false||record.trafficVerified!==false||record.baselineVerified!==false)return null;
 const {history,rows}=record;
 const combined=await hash(draft.proposal+'\n'+draft.undo);
 const first=rows[hashes.proposal],second=rows[combined];
 if(first?.[0]!=='forward'||second?.[0]!==draft.id||hashes.proposal!==history.forwardSha256)return null;
 const full=draft.id==='combined';
 if(full&&(history.combinedSha256!==combined||history.undoSha256!==hashes.rollback||
   history.fixtureSha256!==await hash(JSON.stringify([dual,dualUndo]))))return null;
 const prefixes=[];
 for(const row of vectors.filter(row=>row.id.startsWith('prefix-'))){
  const undo=vectors.find(v=>v.id==='undo-'+row.id.slice(7));
  const [a,b]=await Promise.all([row,undo].map(v=>hash(v.commands.join('\n'))));
  if(rows[a]?.[0]!==row.id||rows[b]?.[0]!==undo.id)return null;
  prefixes.push([rows[a],rows[b]]);
 }
 return {first,second,prefixes,profiles:record.profiles,version:record.version,build:record.build,
  date:record.recordedAt.slice(0,10),history:full?history:null};
}

export async function boundHttp(tx,base,text,undo){
 const none={id:null,verified:false,record:null};
 const draft=[...drafts.values(),...['source','fast','four','six'].map(httpDraft)]
  .find(d=>d&&base===d.baseline&&text===d.proposal&&undo===d.undo);
 const report=tx?.change_report,manual=tx?.manual_rollback;
 if(!draft||tx?.mode!=='transaction'||tx.strict!==true||tx.native_verified!==false||tx.applied!==false||
   tx.cancelled!==false||tx.target_version!=='17.5.1.6'||tx.forward_status!=='PASS'||
   tx.rollback_gate?.source!=='supplied'||report?.rollback?.gate?.source!=='supplied')return none;
 const hashes=report.sha256;
 for(const [key,value] of Object.entries({baseline:base,proposal:text,rollback:undo}))
  if(hashes?.[key]!==await hash(value))return none;
 const gate=g=>g.required===true&&g.verified===true&&g.status==='VERIFIED';
 const verified=!draft.omitted&&tx.status==='PASS'&&report.status==='PASS'&&
  gate(tx.rollback_gate)&&gate(report.rollback.gate)&&report.coverage_gaps===0&&
  tx.finding_count===0&&tx.findings?.length===0&&report.rollback.manual==='PASS'&&report.rollback.residual_count===0&&
  manual?.status==='PASS'&&manual.matches_baseline===true&&manual.residual_objects?.length===0&&
  manual.coverage?.gap_count===0&&manual.steps?.length===dualUndo.length&&
  manual.steps.every((step,i)=>step.status==='STAGED'&&'delete '+step.object===dualUndo[i]);
 // Record failure cannot turn a local check into evidence of device behavior.
 const record=await lookup(draft,hashes).catch(()=>null);
 return {id:draft.id,verified,record};
}

function table(title,head,values){
 const node=el('table');
 node.append(el('caption',title));
 function row(parent,cells,header){
  const tr=el('tr');
  for(const [i,cell] of cells.entries()){
   const value=el(header||!i?'th':'td',cell);
   if(header||!i)value.scope=header?'col':'row';
   tr.append(value);
  }
  parent.append(tr);
 }
 row(node.createTHead(),head,true);
 const body=node.createTBody();
 for(const cells of values)row(body,cells,false);
 return node;
}
const label=profile=>profile.toUpperCase().replace(',',' + ');
function result([bucket,code]){
 return bucket==='A'?'Accepted':bucket==='R'?'Rejected · '+code:'Unconfirmed';
}
function lab(record,id){
 const section=el('section');
 section.id='vHttpLab';
 section.append(el('strong','RC.91 · Paired command validation'));
 if(!record){
  section.append(el('p','Exact paired results are unavailable. No recorded traffic or command outcome applies.'));
  return section;
 }
 const {profiles,first,second,prefixes}=record;
 const omitted=httpDraft(id).omitted;
 const combined=omitted?'Setup + incomplete undo':'Setup + undo';
 section.append(el('p','TMOS '+record.version+' build '+record.build+' · '+record.date+' UTC. Each VE checked and discarded separate TMSH transactions.'),
  table('Recorded VE results',['Transaction',...profiles.map(label)],[
   ['Setup only',...first[4].map(result)],[combined,...second[4].map(result)]]));
 if(omitted&&second[2]==='A')section.append(el('p','Both VEs accepted a transaction that leaves changes behind. The incomplete undo remains blocked.'));
 if(second[4].every(([bucket])=>bucket==='R')){
  const warning=el('p','Both VEs rejected setup and undo together. Keep rollback separate. Check it against the actual post-change configuration before use.');
  warning.dataset.mark='bad';
  section.append(warning);
  if(second[4][0][1]!==second[4][1][1])section.append(el('p','The rejection codes differ between profiles. Review both diagnostics.'));
 }
 section.append(el('p','The combined check includes the setup and selected undo in one transaction. Neither check committed a change, restored a running device or sent a request.'));
 if(!prefixes)return section;
 const more=el('details');
 more.append(el('summary','What if setup stops early?'),
  el('p','Recorded checks of shorter batches. Each cleanup used the matching deletes for that prefix, independently of your selected undo.'));
 for(const [i,profile] of profiles.entries())
  more.append(table(label(profile),['First steps','Setup','With cleanup'],
   prefixes.map(([a,b],n)=>[n+1,result(a[4][i]),result(b[4][i])])));
 section.append(more);
 return section;
}
function replies(history,modeled){
 const section=el('section');
 section.id='vHttpHistory';
 section.append(el('strong','RC.29 · Observed HTTP replies'),
  el('p','These earlier standalone VE runs used the same setup and undo commands. The original baseline and exact client request were not retained.'));
 const phases=[['baseline','Before outage'],['outage','A offline'],['recovered','Recovered']];
 for(const run of history.runs)
  section.append(table(label(run.profile),['Phase','A','B','Errors'],phases.map(([key,name])=>[name,...run[key]])));
 section.append(el('p','All 48 sampled requests succeeded. During each outage the monitor reported A offline and B available. Samples were taken after settling delays. No device failover was tested.'));
 if(modeled){
  const agrees=history.runs.every(run=>phases.every(([phase])=>run[phase][2]===0&&
   modeled.every((member,i)=>member[phase==='outage'?'eligible_after':'eligible_before']===(run[phase][i]>0))));
  section.append(el('p',agrees?'The modeled candidates match the sets of origins that replied. This comparison cannot predict counts, timing or individual requests.':
    'Observed and modeled origins differ. Review the configuration and the outage assumptions.'));
 }
 return section;
}

function candidates(tx,trace,row){
 const flow=trace?.flow,path=flow?.after,r=path?.resilience,q=flow?.request;
 const expected=httpFlowRequest(row.id);
 if(!q||trace.mode!=='transaction'||trace.strict!==true||trace.native_verified!==false||
   trace.applied!==false||trace.cancelled!==false||trace.target_version!==tx.target_version||
   trace.forward_status!=='PASS'||trace.rollback_gate?.source!=='supplied'||
   trace.rollback_gate.verified!==tx.rollback_gate.verified||
   !['baseline','proposal','rollback'].every(k=>trace.change_report?.sha256?.[k]===tx.change_report.sha256[k])||
   q.source!==expected.source||q.destination!==expected.destination||q.port!==expected.port||
   q.vlan!==expected.vlan||q.protocol!=='tcp'||q.route_domain!==0||q.hostname!==''||q.path!==''||
   q.query_supplied!==false||q.source_port!=null||JSON.stringify(q.down)!==JSON.stringify(expected.down)||
   flow.before?.outcome!=='NO_MATCH'||path?.outcome!=='POOL'||path.virtual!=='/Common/qa_vip'||
   path.pool!=='/Common/qa_origin'||path.unresolved_count!==0||
   r?.status!=='MODELED'||r.pool!==path.pool||r.native_verified!==false||r.traffic_verified!==false||
   r.eligible_before!==2||r.eligible_after!==(row.affinity?2:1)||!Array.isArray(r.members)||r.members.length!==2)return null;
 const members=['a','b'].map(s=>r.members.find(m=>m?.member==='/Common/qa_backend_'+s+':8443'));
 const origin=row.id==='six'?'2001:db8:78::':'198.18.78.';
 return members.every((m,i)=>m?.address===origin+(4+i)&&m.port===8443&&m.route?.status==='MATCH'&&
  m.eligible_before===true&&m.eligible_after===(row.affinity||i===1)&&m.failed===(!row.affinity&&i===0))?members:null;
}
export function httpReview(tx,trace,check){
 const root=el('div'),summary=el('section'),path=el('section');
 root.id='vHttpReview';
 summary.id='vHttpRollback';
 path.id='vHttpTrace';
 const row=httpDraft(check.id);
 summary.append(el('strong',check.verified?'All eight deletes restored the model':'Supplied rollback blocked'));
 if(row.omitted){
  summary.append(el('p','Missing command · '+row.omitted),
   el('p','Modeled objects left after rollback · '+(tx.manual_rollback?.residual_objects?.join(', ')||'Unknown')),
   el('p','Choose Complete rollback in the HTTP example and replay to compare.'));
 }
 const members=candidates(tx,trace,row);
 if(row.priority){
  priorityTrace(path,row,trace?.flow?.after,members,table);
  root.append(summary,path,lab(check.record,row.id));
  if(check.record?.repairs?.length)root.append(affinityComparisons(check.record,row.id,table,'vDual',dualTitle));
  if(check.record?.history)root.append(priorityHistory(row,check.record.history,table));
  return root;
 }
 if(row.affinity){
  const modeled=affinityTrace(path,row.id,trace?.flow?.after,members);
  root.append(summary,path,lab(check.record,row.id));
  if(check.record?.repairs?.length)root.append(affinityComparisons(check.record,row.id,table));
  if(check.record?.history)root.append(affinityHistory(row.id,check.record.history,table,modeled));
  return root;
 }
 path.append(el('strong','Offline trace · Synthetic client and outage'),
  el('p','198.18.77.4 → 198.18.77.3:80 · TCP on /Common/qa_client'));
 if(members){
  const eligible=ok=>ok?'Eligible':'Excluded';
  path.append(el('p','Before setup · No matching listener. After setup · qa_vip → qa_origin.'),
   table('Configured pool candidates',['Origin','Healthy','A down'],
    members.map((m,i)=>[(i?'B':'A')+' · '+m.address+':'+m.port,eligible(m.eligible_before),eligible(m.eligible_after)])),
   el('p','The simulation assumes A fails and B stays healthy. No packets were sent. Health and member selection are unverified.'));
  if(trace.flow.rollback?.matches_modeled_path===true)
   path.append(el('p',check.verified?'This request returns to its original modeled path after the supplied rollback.':
    'The request path returns to its starting state, but the configuration does not. Keep rollback blocked.'));
 }else path.append(el('p','The outage simulation could not be confirmed. No candidate comparison is available.'));
 root.append(summary,path,lab(check.record,check.id));
 if(check.record?.history)root.append(replies(check.record.history,members));
 else if(row.omitted)root.append(el('p','The historical HTTP receipt covers the complete undo only. This selection omits a command.'));
 return root;
}

export function mountHttpBuilder(root,{pending,apply}){
 const serviceLabel=el('label','Listener'),service=el('select');
 service.id='vHttpService';
 service.add(new Option('HTTP · Backend outage','original'));
 service.add(new Option('HTTP · Source address persistence','source'));
 service.add(new Option('FastHTTP · No persistence','fast'));
 service.add(new Option('IPv4 · Priority groups','four'));
 service.add(new Option('IPv6 · Priority groups','six'));
 serviceLabel.append(service);
 const label=el('label','Supplied rollback'),select=el('select'),guide=el('p'),preview=el('details');
 select.id='vHttpCase';
 for(const [id,row] of drafts){
  const title=row.omitted?'Skip '+row.omitted.replace('delete ','').replace('/Common/',''):'Complete rollback';
  select.add(new Option(title,id));
 }
 label.append(select);
 const batch=el('pre',proposal),undo=el('pre'),button=el('button','Replay HTTP offline'),error=el('p');
 guide.setAttribute('role','status');
 batch.id='vHttpSetup';undo.id='vHttpUndo';
 preview.append(el('summary','Preview setup and rollback'),el('strong','Set up the service'),batch,el('strong','Undo the setup'),undo);
 button.type='button';button.id='vHttpGenerate';
 error.setAttribute('role','alert');
 root.replaceChildren(el('p','Choose a listener for a two-member pool. Compare the synthetic trace, earlier HTTP replies and separate VE command checks.'),
  el('p','Lab addresses and interface assignments only. No device will be contacted.'),
  serviceLabel,label,guide,preview,button,error);
 const choice=()=>service.value==='original'?drafts.get(select.value):httpDraft(service.value);
 function render(){
  const row=choice();
  select.disabled=service.value!=='original';
  batch.textContent=row.proposal;
  undo.textContent=row.undo;
  guide.textContent=row.priority?'Simulate a primary outage. Compare group 10 with group 5 and review '+(row.id==='six'?'the failed IPv6 failback check and its repeat.':'the earlier IPv4 replies.'):
   row.id==='source'?'Check all eight deletes and inspect the source address persistence profile. Compare earlier runs with two and four clients.':
   row.id==='fast'?'Check all eight deletes and inspect the FastHTTP profile. Compare earlier replies without persistence.':
   row.omitted?'Deliberately leave out one delete. Check whether the entire configuration returns to its starting state.':
   'Simulate an outage of origin A. Check all eight deletes and compare the modeled candidates with recorded replies.';
  error.textContent='';
 }
 service.onchange=()=>{pending();select.value='combined';render()};
 select.onchange=()=>{pending();render()};
 button.onclick=async()=>{
  if(button.disabled)return;
  button.disabled=true;
  try{await apply(choice())}
  catch{error.textContent='Unable to check the HTTP example. Review the inputs and retry.'}
  finally{button.disabled=false}
 };
 render();
}
