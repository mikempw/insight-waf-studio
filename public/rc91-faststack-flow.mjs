// A diagnostic over the exact forward and supplied rollback bytes. It never
// changes the verifier decision, generates a receipt or sends a packet.
import {faststackDraft} from './rc91-faststack-builder.mjs';
import {labBase} from './rc91-tmsh.mjs';

const sha=async text=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text))),
 b=>b.toString(16).padStart(2,'0')).join('');
const empty=trace=>trace?.outcome==='NO_MATCH'&&trace.virtual===null&&trace.pool===null&&
 trace.matching_listeners===0&&trace.unresolved_count===0&&trace.members?.length===0;
const field=(tag,text)=>{
 const node=document.createElement(tag);
 node.textContent=text;
 return node;
};

export async function modeledTransport(row,original,inspect){
 try{
  const draft=faststackDraft(row.id);
  const {text,undo}=draft;
  if(text!==row.text||undo!==row.undo||!['PASS','REVIEW'].includes(original.status))return null;
  const protocol=text.includes(' ip-protocol udp ')?'udp':'tcp';
  const request={source:'192.0.2.8',destination:'198.51.100.186',port:443,protocol};
  const tx=await inspect(8,labBase,text,'17.5.1.6\n'+undo,JSON.stringify(request));
  const [base,change,inverse]=await Promise.all([labBase,text,undo].map(sha));
  for(const result of [original,tx]){
   const hashes=result.change_report?.sha256;
   if(result.error||result.mode!=='transaction'||result.strict!==true||result.applied!==false||
     result.native_verified!==false||result.cancelled!==false||result.target_version!=='17.5.1.6'||
     result.status!==original.status||result.forward_status!==original.forward_status||
     result.rollback_gate?.source!=='supplied'||result.manual_rollback?.matches_baseline!==true||
     hashes?.baseline!==base||hashes.proposal!==change||hashes.rollback!==inverse||hashes.network!==null)return null;
  }
  const f=tx.flow,r=f.request,p=f.after,m=p?.members?.[0],health=p?.health;
  const prefix=draft.source==='fastpath'?'/Common/qa_fp_':'/Common/qa_ctl_';
  const attachments=draft.commands.at(-1).split(' profiles add { ')[1].split(' } persist ')[0].split(' } source-address-translation ')[0];
  const profiles=Array.from(attachments.matchAll(/(\/Common\/[\w-]+)(?= |$)/g),x=>x[1]);
  if(!['CHANGED','INDETERMINATE'].includes(f.status)||!empty(f.before)||!empty(f.rollback?.trace)||
     f.rollback.matches_modeled_path!==true||r.protocol!==protocol||r.port!==443||r.route_domain!==0||
     r.destination!==request.destination||r.source!==request.source||r.source_port!=null||
     r.vlan!==''||r.hostname!==''||r.path!==''||r.sni!=null||r.query_supplied!==false||
     p.outcome!=='POOL'||p.matching_listeners!==1||p.unresolved_count!==0||
     p.virtual!==prefix+'vip'||p.default_pool!==prefix+'pool'||p.pool!==p.default_pool||
     p.match?.destination!=='/Common/198.51.100.186:443'||p.member_count!==1||p.members.length!==1||
     m.address!=='192.0.2.186'||m.port!==443||m.member!==prefix+'node:443'||
     m.admin_disabled!==false||m.priority_active!==true||p.snat?.type!=='automap'||
     JSON.stringify(p.profiles)!==JSON.stringify(profiles)||
     p.default_persistence!==(text.includes(' persist replace-all-with ')?'/Common/cookie':null)||
     health?.status!=='OMITTED'||health.native_verified!==false||health.traffic_verified!==false||
     health.health_verified!==false||health.monitors?.length!==0)return null;
  return Object.freeze({protocol,virtual:p.virtual,pool:p.pool,backend:m.address+':'+m.port,
   uncertain:f.status==='INDETERMINATE'||original.status==='REVIEW',trafficVerified:false});
 }catch{return null}
}

export async function transportPath(row,tx,inspect){
 const trace=await modeledTransport(row,tx,inspect);
 if(!trace)return null;
 const panel=document.createElement('details'),steps=document.createElement('ol');
 panel.id='vFaststackPath';
 steps.append(field('li','Before · No matching listener'),
  field('li','Proposed · '+trace.protocol.toUpperCase()+' 198.51.100.186:443 → '+trace.virtual+' → '+trace.pool+' → '+trace.backend),
  field('li','After rollback · No matching listener'));
 panel.append(field('summary','Modeled packet path'),steps);
 if(trace.uncertain)panel.append(field('p','Only the configured route is shown. The profile combination still needs review.'));
 panel.append(field('p','No live traffic was sent. This example assumes an available backend and has no health monitor. The path cannot confirm TLS or service availability.'));
 return panel;
}
