// RC.32 kept origin sequences. Only separate RC.91 validate-only receipts
// bind the reconstructed priority commands, including their combined deletes.
import {dualVectors} from './rc91-dual-vectors.mjs';
import {dualUndo} from './rc91-http-vectors.mjs';
import {labBase} from './rc91-tmsh.mjs';
import {replayLookup} from './rc91-affinity-builder.mjs';

const binding='6aa616c9f5c894109a2d8602bab551abf2ff29dfaf3bf6ac6c260d396a6b2358';
const rows=dualVectors();
const drafts=new Map(rows.filter(r=>['four','six'].includes(r.id)).map(({id,commands})=>{
 const v6=id==='six';
 const request=Object.freeze({source:v6?'2001:db8:77::4':'198.18.77.4',
  destination:v6?'2001:db8:77::3':'198.18.77.3',port:80,protocol:'tcp',vlan:'/Common/qa_client',
  down:Object.freeze(['/Common/qa_backend_a:8443'])});
 return [id,Object.freeze({id,priority:true,family:v6?'IPv6':'IPv4',request,baseline:labBase,
  proposal:commands.join('\n'),undo:dualUndo.join('\n')})];
}));
export function dualDraft(id){return drafts.get(id)??null}
export async function dualLookup(row,hashes){
 if(!row||row!==dualDraft(row.id))return null;
 const {default:data}=await import('./rc91-dual-data.mjs');
 return replayLookup(row,hashes,data,binding,'paired-dual-reference',rows);
}

const labels={combined:'Setup and undo','minimum-two':'Two active members','minimum-three':'Three active members',
 'same-tier':'Same group',reverse:'Priority reversed',disabled:'Primary disabled','no-translation':'No source translation',
 'source-bits':'Host bits in source network','source-host':'Single source','source-any':'All sources',
 'host-bare':'Host without prefix','network-bare':'Network address without prefix',
 'source-other':'Other source family','network-bits':'Network mask on listener','host-mask':'Host mask on listener',
 port:'Listener port','duplicate-node':'Duplicate node address',mixed:'Mixed pool families','other-pool':'Other pool family',
 'bad-profile':'Protocol mismatch','unknown-monitor':'Missing monitor'};
export function dualTitle(id){
 const [family,...key]=id.split('-');
 return (family==='six'?'IPv6':'IPv4')+' · '+(labels[key.join('-')]??key.join(' '));
}

const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
const endpoint=(ip,port)=>ip.includes(':')?'['+ip+']:'+port:ip+':'+port;
function active(stage,member){
 return stage?.status==='MODELED'&&stage.native_verified===false&&stage.min_active_members===1&&
  stage.threshold_met===true&&stage.active_count===1&&stage.active_groups?.length===1&&
  stage.active_groups[0]===member.priority_group&&stage.active_members?.length===1&&stage.active_members[0]===member.member;
}
export function priorityTrace(section,row,after,members,table){
 const r=after?.resilience,recovery=r?.recovery;
 section.id='vDualTrace';
 section.append(el('strong','Offline trace · '+row.family+' priority groups'),
  el('p',row.request.source+' → '+endpoint(row.request.destination,80)+' · TCP on /Common/qa_client'));
 const known=members&&members.every((m,i)=>m.priority_group===(i?5:10)&&m.priority_active_before===(i===0)&&
  m.priority_active_after===(i===1))&&active(r.priority_before,members[0])&&active(r.priority_after,members[1])&&
  recovery?.status==='UNKNOWN'&&recovery.active_members===null&&recovery.convergence_seconds===null&&
  recovery.native_verified===false&&recovery.traffic_verified===false;
 if(known){
  section.append(el('p','qa_vip → qa_origin · Minimum active members 1. The higher group takes priority when both origins are healthy.'),
   table('Modeled pool candidates',['Origin','Group','Healthy','A down'],members.map((m,i)=>[
    i?'B':'A',m.priority_group,m.priority_active_before?'Active':'Standby',m.failed?'Offline':'Active'])),
   el('p',members.map((m,i)=>(i?'B':'A')+' · '+endpoint(m.address,m.port)).join(' / ')));
 }else section.append(el('p','The priority simulation could not be confirmed. No candidate comparison is available.'));
 section.append(el('p','After A returns, the active group and failback time are unknown. No packets were sent. The model does not measure health or predict individual replies.'));
}
function count(traffic){
 return ['A','B'].map(origin=>Array.from(traffic).filter(c=>c===origin).length);
}
function samples(title,run,table){
 const labels=['Healthy','A offline'];
 return table(title,['Phase','A','B'],run.samples.map((traffic,i)=>[labels[i]??
  (run.failedAtSeconds?'Return + '+run.failedAtSeconds+' s':'Return '+(i-1)),...count(traffic)]));
}
export function priorityHistory(row,history,table){
 const {sample,initial,timing}=history;
 const section=el('section');
 section.id='vDualHistory';
 section.append(el('strong','RC.32 · Observed '+row.family+' HTTP replies'),
  el('p','Earlier lab traffic samples. The archive lacks the exact build, starting configuration, client request and command hash. These counts describe that lab only.'));
 if(row.id==='four'){
  section.append(samples('IPv4 run · 8 replies per sample',sample,table),
   el('p','All eight requests reached B during the outage and A in the return sample. No recovery time was recorded.'));
  return section;
 }
 const failed=el('p','The first IPv6 failback check failed. At '+initial.failedAtSeconds+' seconds, two of eight replies still came from B.');
 failed.dataset.mark='bad';
 section.append(failed,samples('First IPv6 run',initial,table));
 const detail=el('details');
 detail.append(el('summary','Intermediate IPv6 timing run'),samples('Separate run · Sample times unavailable',timing,table),
  el('p','Two mixed return samples were followed by four samples with replies from A only.'));
 section.append(detail,table('Confirming IPv6 run · Times from A returning',['Phase','Group','A','B'],[
  ['Healthy','—',...count(sample.samples[0])],['A offline','—',...count(sample.samples[1])],
  ...sample.probes.map(p=>[p.seconds+' s',p.current,...count(p.traffic)])]),
  el('p','The repeat met the lab rule at the 21-second check. At both 16 and 21 seconds, the current group was 10 and all eight replies came from A.'),
  el('p','The runs differed. A fixed waiting period cannot establish recovery. Confirm the active group and actual replies together.'));
 return section;
}
