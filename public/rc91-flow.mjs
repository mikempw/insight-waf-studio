// Read-only diagnostics on a fresh copy of a reviewed configuration merge.
// No trace or request fields are added to the review or its downloads.
import {mountDnsQuery,dnsQueryMatches,dnsSiteSelection} from './rc91-failover-builder.mjs';
import {sourceMaskForInputs,sourceGroupPanel} from './rc91-sourcemask-builder.mjs';
import {cookieForInputs,cookiePanel} from './rc91-cookieprofile-builder.mjs';
import {httpOptionsForInputs,httpOptionsPanel} from './rc91-httpoptions-builder.mjs';
const el=(tag,text='')=>{
 const node=document.createElement(tag);
 node.textContent=text;
 return node;
};
const outcomes={
 POOL:'Configured pool',NO_MATCH:'No matching virtual server',AMBIGUOUS:'Listener selection is uncertain',
 DISABLED:'Selected listener disabled',REJECT:'Configured to reject',FORWARD:'Forwarding listener',
 NO_POOL:'No static pool',EMPTY_POOL:'Empty pool',NO_CANDIDATES:'No enabled candidates',
 UNRESOLVED_POOL:'Unresolved pool reference',UNRESOLVED_POLICY:'Policy routing unresolved',
 AFM_DROP:'Enforced rule specifies drop',AFM_REJECT:'Enforced rule specifies reject',
 UNRESOLVED_FIREWALL:'Firewall decision unresolved'
};
const states={
 CHANGED:'Modeled path changed',UNCHANGED:'Modeled path unchanged',
 INDETERMINATE:'Path uncertain',NOT_RUN:'Proposed path unavailable'
};
async function digest(text){
 const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));
 return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}
function addressMatches(input,canonical,domain){
 const [ip,rd='0']=input.split('%');
 if(Number(rd)!==domain)return false;
 if(ip===canonical)return true;
 // Compare IPv6 spellings locally, including IPv4-mapped addresses.
 return ip.includes(':')&&canonical.includes(':')&&
  new URL('http://['+ip+']/').hostname===new URL('http://['+canonical+']/').hostname;
}
async function matches(draft,original,tx,request){
 const q=tx.flow?.request;
 if(!q||tx.mode!=='merge'||tx.strict!==true||tx.native_verified!==false||
    tx.target_version!==original.target_version||tx.forward_status!==original.forward_status||
    !Object.hasOwn(states,tx.flow.status)||!tx.flow.before||
    (tx.flow.status==='NOT_RUN')!==(tx.forward_status==='FAIL')||
    (tx.flow.status==='NOT_RUN')!==!tx.flow.after||
    !addressMatches(request.source,q.source,q.route_domain)||
    !addressMatches(request.destination,q.destination,q.route_domain)||
    request.protocol!==q.protocol||request.port!==q.port||request.vlan!==q.vlan||
    !dnsQueryMatches(request.dns_query,q.dns_query)||
    [tx.flow.before,tx.flow.after,tx.flow.rollback?.trace].some(t=>t?.dns&&t.dns.transport!==q.protocol)||
    request.source_port!==(q.source_port??undefined)||
    (request.sni?.toLowerCase()??undefined)!==q.sni||
    request.method!==q.method||request.hostname!==q.hostname||request.uri.split('?')[0]!==q.path||
    request.uri.includes('?')!==q.query_supplied)return false;
 // Flow warnings can change the diagnostic report's rollback gate. Bind
 // the two merge inputs, never transfer a rollback result between reports.
 const [baseline,proposal]=await Promise.all([digest(draft.baseline),digest(draft.proposal)]);
 return [original,tx].every(report=>{
  const hashes=report.change_report?.sha256;
  return hashes?.baseline===baseline&&hashes.proposal===proposal&&hashes.network===null;
 });
}

// Treat partial inventories and contradictory worker output as unknown. The
// Rust model owns priority activation, independent of the merge verdict.
function priorityKnown({priority:p,members,member_count}){
 if(!p||p.native_verified!==false||!['MODELED','DISABLED'].includes(p.status)||
    members.length!==member_count||!Array.isArray(p.active_members)||
    p.active_count!==p.active_members.length)return false;
 const active=new Set(p.active_members);
 const ranked=p.status==='MODELED';
 if(active.size!==p.active_count||new Set(members.map(m=>m.member)).size!==member_count||
    members.filter(m=>m.priority_active).length!==p.active_count)return false;
 if(ranked){
  if(!Number.isInteger(p.min_active_members)||p.min_active_members<1||!Array.isArray(p.active_groups)||
     p.threshold_met!==(p.active_count>=p.min_active_members)||
     p.active_groups.some(g=>!members.some(m=>m.priority_group===g&&m.priority_active)))return false;
 }else if(p.min_active_members!==0||p.threshold_met!==null||p.active_groups!==null)return false;
 const groups=new Set(p.active_groups??[]);
 return members.every(m=>typeof m.admin_disabled==='boolean'&&Number.isInteger(m.priority_group)&&
  m.priority_group>=0&&m.priority_active===active.has(m.member)&&
  m.priority_active===(!m.admin_disabled&&(!ranked||groups.has(m.priority_group))));
}
function poolMembers(box,trace){
 const {members,priority:p,member_count:count}=trace;
 const unresolved=trace.availability?.status==='UNRESOLVED';
 const known=!unresolved&&priorityKnown(trace);
 box.append(el('strong','Configured members · '+count));
 if(known){
  const ranked=p.status==='MODELED';
  box.append(el('p',ranked?'Minimum active members · '+p.min_active_members:'Priority group activation is off'));
  const groups=ranked&&p.active_groups.length?' · '+(p.active_groups.length===1?'group ':'groups ')+p.active_groups.join(', '):'';
  box.append(el('p',p.active_count+' eligible if healthy'+groups));
  if(p.threshold_met===false&&!trace.warnings.length)
   box.append(el('p','Available members cannot meet min-active-members even with all priority groups active.'));
 }else{
  box.append(el('p','Priority eligibility unknown. '+(p?.status==='UNKNOWN'&&p.reason||
   'Check the complete pool and member configuration.')));
 }
 let list=el('ul');
 list.className='flowMembers';
 box.append(list);
 for(const [i,m] of members.entries()){
  if(i===5){
   const more=el('details');
   list=el('ul');list.className='flowMembers';
   more.append(el('summary','Show remaining members · '+(members.length-5)),list);
   box.append(more);
  }
  const host=m.address?.includes(':')?'['+m.address+']':m.address;
  const label=unresolved?'Unknown':m.admin_disabled===true?'Disabled':!known?'Unknown':m.priority_active?'Eligible if healthy':'Standby';
  const group=Number.isInteger(m.priority_group)?' · group '+m.priority_group:'';
  const row=el('li');
  const endpoint=trace.dnat?.status==='UNRESOLVED'?'Destination unresolved':host&&m.port?host+':'+m.port:'Address unresolved';
  row.append(el('b',label),el('span',m.member+group),el('span',endpoint));
  list.append(row);
 }
}
// A modeled pool rule is separate from monitored state. Only display the
// hypothetical outage when its members agree with the priority inventory.
function consistentOutage(trace,outage){
 const {priority,members}=trace;
 if(!priorityKnown(trace)||priority.threshold_met!==true||members.length>128||
    !Number.isInteger(outage.failed_group)||outage.failed_group!==priority.active_groups[0])return false;
 const down=members.filter(m=>m.priority_active&&m.priority_group===outage.failed_group);
 const remaining=members.filter(m=>!m.admin_disabled&&m.priority_group!==outage.failed_group);
 const groups=outage.active_groups;
 if(!down.length||!Array.isArray(groups)||groups.length>remaining.length||
    groups.some((g,i)=>!Number.isInteger(g)||i&&groups[i-1]<=g||!remaining.some(m=>m.priority_group===g)))return false;
 const active=remaining.filter(m=>groups.includes(m.priority_group));
 const same=(list,rows)=>Array.isArray(list)&&list.length===rows.length&&
  rows.every((m,i)=>m.member===list[i]);
 const min=priority.min_active_members,last=groups.at(-1);
 return same(outage.down_members,down)&&same(outage.active_members,active)&&
  outage.status===(active.length?'MODELED':'NO_CANDIDATES')&&outage.threshold_met===(active.length>=min)&&
  active.filter(m=>m.priority_group!==last).length<min&&
  remaining.every(m=>groups.includes(m.priority_group)||(outage.threshold_met&&m.priority_group<last));
}
// Limits describe configured values. Preserve omission and zero separately.
// Queue occupancy, retry counts and recovery require observations from TMM.
function connectionLimits(policy,expand){
 const details=el('details');
 details.className='flowLimits';details.open=expand;
 details.append(el('summary','Connection limits and recovery'));
 if(policy.native_verified!==false||policy.traffic_verified!==false||
    typeof policy.reason!=='string'||!Array.isArray(policy.member_limits)||
    policy.member_limits.length>128)throw Error();
 const value=n=>{
  if(n===null)return 'not set';
  if(!Number.isSafeInteger(n)||n<0||n>4294967295)throw Error();
  return String(n);
 };
 if(policy.status==='CONFIGURED'){
  const toggle=policy.queue_on_connection_limit;
  if(toggle!==null){
   if(typeof toggle!=='boolean')throw Error();
   details.append(el('p','Queue on limit · '+(toggle?'enabled':'disabled')));
  }
  for(const [key,title] of [['virtual_connection_limit','Virtual server limit'],['queue_depth_limit','Queue depth'],['queue_time_limit','Queue time'],
    ['slow_ramp_time','Slow ramp'],['reselect_tries','Reselection attempts']]){
   if(key==='reselect_tries'&&policy[key]>65535)throw Error();
   if(policy[key]!==null)details.append(el('p',title+' · '+value(policy[key])));
  }
  for(const [key,title] of [['service_down_action','Pool action'],['service_down_immediate_action','Virtual server action']]){
   const action=policy[key];
   if(action===null)continue;
   if(!['drop','none','reset','reselect'].includes(action)||
      key==='service_down_immediate_action'&&action==='reselect')throw Error();
   details.append(el('p',title+' · '+action));
  }
  for(const m of policy.member_limits){
   if(typeof m.member!=='string'||!m.member||m.member.length>512)throw Error();
   details.append(el('p',m.member+' · Member limit '+value(m.connection_limit)+' · Node limit '+value(m.node_connection_limit)));
  }
 }else if(policy.status==='UNRESOLVED')details.append(el('p','Connection settings unresolved'));
 else throw Error();
 details.append(el('p',policy.reason),el('p','No live counters or connection outcomes were measured.'));
 return details;
}
function healthSelection(trace,expand){
 const {status,mode,monitors,required,tolerated_failures:loss,failover,reason}=trace.health;
 const detail=el('details');
 detail.className='flowHealth';detail.open=expand;
 detail.append(el('summary','Pool health checks'));
 if(!['native_verified','health_verified','traffic_verified'].every(key=>trace.health[key]===false)||
    !Array.isArray(monitors)||monitors.length>32||!trace.pool)throw Error();
 if(status==='MODELED'){
  const n=monitors.length;
  if(!Number.isInteger(required)||required<1||required>n||loss!==n-required||
     new Set(monitors).size!==n||monitors.some(name=>typeof name!=='string'||!name||name.length>256)||
     !['MIN','AND','SINGLE'].includes(mode)||mode==='SINGLE'&&n!==1||mode==='AND'&&n<2||
     mode!=='MIN'&&required!==n)throw Error();
  detail.append(el('p','Required per member · '+required+' of '+n),
   el('p',monitors.join(', ')),el('p','Checks that can fail per member · '+loss));
  for(const monitor of monitors){
   const seen=new Set();
   let name=monitor;
   const defs=trace.health.definitions;
   while(defs&&Object.hasOwn(defs,name)){
    if(seen.has(name)||seen.size>=8)throw Error();
    seen.add(name);
    const {interval,timeout,parent}=defs[name];
    if(interval===null&&timeout===null){name=parent;continue}
    if(!Number.isSafeInteger(interval)||!Number.isSafeInteger(timeout)||
       interval<1||timeout<=interval||timeout>4294967295)throw Error();
    const via=name===monitor?'':' (inherited)';
    detail.append(el('p',monitor+via+' · Check every '+interval+
     (interval===1?' second':' seconds')+' · Timeout after '+timeout+' seconds'));
    break;
   }
  }
  if(failover&&consistentOutage(trace,failover)){
   const down=failover.down_members,active=failover.active_members;
   const lost=loss+1;
   detail.append(el('strong','Hypothetical loss of group '+failover.failed_group),
    el('p','Assume '+lost+' failed '+(lost===1?'check':'checks')+' on each of these members and healthy survivors.'),
    el('p','Unavailable · '+down.join(', ')),
    el('p',active.length?'Then eligible · '+active.join(', '):'No eligible members remain.'));
   if(!failover.threshold_met)detail.append(el('p','The remaining members cannot meet the priority minimum.'));
  }else detail.append(el('p','Group outage unavailable. Check the priority settings and member inventory.'));
 }else{
  const labels={OMITTED:'Pool monitor omitted',DISABLED:'Pool checks disabled',UNRESOLVED:'Monitor rule unresolved'};
  if(!Object.hasOwn(labels,status)||mode!==null||monitors.length||required!==null||loss!==null||failover!==null)throw Error();
  detail.append(el('p',labels[status]));
 }
 if(reason)detail.append(el('p',reason));
 detail.append(el('p','No live health, failover time or traffic delivery was measured.'));
 return detail;
}
// Describe the Rust first-match trace. Do not render request text, policy
// literals or arbitrary condition metadata (which could include a query).
const fieldLabels={method:'HTTP method',hostname:'HTTP hostname',path:'URI path',uri:'Full URI'};
const operatorLabels={equals:'exact match','starts-with':'prefix','ends-with':'suffix',contains:'substring'};
function conditionLabel(c){
 if(!Object.hasOwn(fieldLabels,c.field)||!Object.hasOwn(operatorLabels,c.operator)||
    ![c.negated,c.case_sensitive,c.matched].every(v=>typeof v==='boolean'))return 'Condition unknown';
 return [fieldLabels[c.field],operatorLabels[c.operator],c.case_sensitive?'case-sensitive':'case-insensitive',
  c.negated?'negated':'',c.matched?'matched':'did not match'].filter(Boolean).join(' · ');
}
function policyRules(box,trace){
 const rules=trace.rules_checked;
 const unresolved=trace.outcome==='UNRESOLVED_POLICY';
 box.append(el('p','Policy · '+trace.policy));
 if(!rules.length)return;
 const shown=rules.slice(0,6);
 // Preserve a late match even when earlier skips exceed the display limit.
 if(rules.length>6&&rules.at(-1).matched)shown[5]=rules.at(-1);
 const list=el('ol');
 list.className='flowRules';
 for(const row of shown){
  const entry=el('li');
  const state=row.matched?(unresolved?'Conditions met, action unresolved':'Matched'):'Skipped';
  entry.append(el('b',state+' · '+row.rule+' (ordinal '+row.ordinal+')'));
  const conditions=row.conditions.slice(0,4);
  if(!conditions.length)entry.append(el('span','No conditions required'));
  if(!row.matched&&conditions.every(c=>c.matched)){
   const failed=row.conditions.find(c=>!c.matched);
   if(failed)conditions[3]=failed;
  }
  for(const c of conditions)entry.append(el('span',conditionLabel(c)));
  if(row.conditions.length>4)entry.append(el('span','Showing 4 of '+row.conditions.length+' conditions.'));
  list.append(entry);
 }
 box.append(list);
 if(rules.length>shown.length||trace.rules_truncated)
  box.append(el('p','Showing '+shown.length+' of '+rules.length+' recorded checks.'+
   (trace.rules_truncated?' Later checks were omitted by the model.':'')));
 if(unresolved)return;
 if(trace.rule&&!shown.some(row=>row.matched&&row.rule===trace.rule))
  box.append(el('p','Selected rule · '+trace.rule));
 if(!trace.rule&&trace.pool&&trace.pool===trace.default_pool&&trace.outcome!=='UNRESOLVED_POOL')
  box.append(el('p','No rule matched. The listener uses its default pool.'));
}
// The WAF diagnostic describes configuration references only. A candidate
// pool must stay separate from the actual flow outcome and member list.
function wafSelection(waf){
 const detail=el('div');
 detail.className='flowWaf';
 const labels={SELECTED:'WAF policy selected',DISABLED:'Rule disables WAF',NO_ACTION:'No matching WAF action'};
 const selected=waf.status==='SELECTED';
 const path=value=>typeof value==='string'&&value.startsWith('/');
 const known=waf.native_verified===false&&waf.enforcement_verified===false&&
  typeof waf.client_ssl==='boolean'&&(waf.candidate_pool===null||path(waf.candidate_pool))&&
  (waf.ltm_policy===null||path(waf.ltm_policy))&&(waf.rule===null||typeof waf.rule==='string')&&
  (waf.status==='NO_ACTION'||(waf.ltm_policy&&waf.rule))&&
  Object.hasOwn(labels,waf.status)&&(selected?path(waf.policy)&&(waf.blocking===null||typeof waf.blocking==='boolean'):
   waf.policy===null&&waf.blocking===null);
 detail.append(el('strong',known?labels[waf.status]:'WAF selection unresolved'));
 if(known&&waf.conditional_on_access===true)
  detail.append(el('p','Conditional on access. The APM policy has no explicit decision path. The request may never reach this WAF action or pool.'));
 if(known){
  if(waf.ltm_policy)detail.append(el('p','LTM policy · '+waf.ltm_policy+(waf.rule?' · rule '+waf.rule:'')));
  if(selected){
   detail.append(el('p','ASM policy · '+waf.policy));
   if(typeof waf.blocking==='boolean')detail.append(el('p','Configured blocking mode · '+(waf.blocking?'enabled':'disabled')));
  }
  if(waf.candidate_pool)detail.append(el('p','Candidate pool · '+waf.candidate_pool));
  if(waf.client_ssl)detail.append(el('p','This selection assumes successful TLS termination. No TLS handshake was tested.'));
 }else if(waf.status==='UNRESOLVED'&&waf.reason){
  detail.append(el('p',waf.reason));
 }
 detail.append(el('p','Check ASM provisioning. No WAF enforcement, HTTP allow or block decision, or traffic delivery was verified.'));
 return detail;
}
// An APM ending is a configured node in a policy graph. It does not
// establish a decision for this request, or prove access to a backend.
function accessSelection(access){
 const detail=el('div');
 detail.className='flowAccess';
 const {status,profile,policy,start_item,default_ending,endings}=access;
 const path=name=>typeof name==='string'&&name.startsWith('/');
 const ending=name=>name==='ALLOW'||name==='DENY';
 const graph=status==='BRANCHES';
 const known=access.native_verified===false&&access.authentication_verified===false&&
  (profile===null||path(profile))&&(policy===null||path(policy))&&Array.isArray(endings)&&
  (graph?path(profile)&&path(policy)&&typeof start_item==='string'&&start_item.length>0&&
    endings.includes(default_ending)&&endings.length<=2&&endings.every(ending)&&
    new Set(endings).size===endings.length:
    (status==='UNRESOLVED'||status==='EMPTY'&&path(profile)&&path(policy))&&
    !endings.length&&start_item===null&&default_ending===null);
 detail.append(el('strong',known&&graph?'Configured access branches':
  known&&status==='EMPTY'?'Empty access policy':'Access policy unresolved'));
 if(known){
  if(profile)detail.append(el('p','Access profile · '+profile));
  if(policy)detail.append(el('p','Access policy · '+policy));
  if(graph){
   detail.append(el('p','Start item · '+start_item),el('p','Reachable endings · '+endings.join(' or ')),
    el('p','Configured default · '+default_ending));
  }else if(typeof access.reason==='string'&&access.reason)detail.append(el('p',access.reason));
 }
 detail.append(el('p','No branch was evaluated. Authentication, session state and traffic delivery remain unverified.'));
 return detail;
}
// A staged rule is a comparison. Only an enforced action can stop the
// modeled path. Reject contradictory diagnostics before drawing a route.
const firewallStops=['AFM_DROP','AFM_REJECT','UNRESOLVED_FIREWALL'];
function firewallSelection(trace,request){
 const f=trace.firewall,detail=el('div');
 if(f.native_verified!==false||f.traffic_verified!==false||!(f.enforced||f.staged))throw Error();
 detail.className='flowFirewall';
 if(request){
  detail.append(el('p',request.protocol.toUpperCase()+' · Source port '+(request.source_port??'unspecified')+
   ' → Destination port '+request.port));
 }
 let stop=null;
 for(const key of ['enforced','staged']){
  const entry=f[key];
  if(entry===null)continue;
  const staged=key==='staged';
  const {status,policy,rule_list,rule,action,checked,reason}=entry;
  if(!Number.isSafeInteger(checked)||checked<0||typeof reason!=='string')throw Error();
  const section=el('div');
  section.className=staged?'flowStaged':'flowEnforced';
  section.append(el('strong',staged?'Staged AFM · comparison only':'Enforced AFM'));
  if(policy)section.append(el('p','Firewall policy · '+policy));
  if(status==='MATCH'){
   if(!checked||!policy||!rule||!['accept','accept-decisively','drop','reject'].includes(action))throw Error();
   if(rule_list)section.append(el('p','Rule list · '+rule_list));
   section.append(el('p','Matched rule · '+rule+' · '+action));
   if(staged)section.append(el('p','This staged match does not stop the request.'));
   else if(action==='accept'||action==='accept-decisively')
    section.append(el('p','This rule permits the modeled path to continue. Other policies may still prevent delivery.'));
   if(!staged&&action==='drop')stop='AFM_DROP';
   if(!staged&&action==='reject')stop='AFM_REJECT';
  }else{
   if(!['NO_MATCH','UNRESOLVED'].includes(status)||action!==null)throw Error();
   section.append(el('p',status==='NO_MATCH'?'No matching firewall rule':'Firewall rule unresolved'));
   if(!staged)stop='UNRESOLVED_FIREWALL';
  }
  section.append(el('p','Rules checked · '+checked));
  if(status!=='MATCH')section.append(el('p',reason));
  detail.append(section);
 }
 if(stop?(trace.outcome!==stop||trace.pool||trace.waf||trace.member_count):firewallStops.includes(trace.outcome))throw Error();
 detail.append(el('p','This hypothetical path assumes the virtual server configuration can be loaded. Live enforcement and traffic delivery remain unverified.'));
 return detail;
}
// Compare an HTTP request with configured A-pool membership only. The service
// port belongs to the GTM monitor target and is never part of an A response.
function publicationSelection(trace,q){
 const detail=el('div'),p=trace.publication;
 detail.className='flowPublication';
 const labels={MATCHED_ENDPOINT:'Configured GTM service matches this listener',PORT_DIFFERS:'Configured GTM service port differs',
  HOST_UNLISTED:'Hostname absent from the Wide IP list',ADDRESS_UNLISTED:'Listener address absent from the A pool',
  UNRESOLVED:'Publication unresolved'};
 const resolved=['MATCHED_ENDPOINT','PORT_DIFFERS'].includes(p.status);
 const listed=resolved||p.status==='ADDRESS_UNLISTED';
 const host=q.hostname.toLowerCase().replace(/:\d+$/,'').replace(/\.$/,'');
 const named=path=>typeof path==='string'&&/^\/Common\/[a-zA-Z0-9_.-]+$/.test(path);
 const endpoint=typeof p.endpoint==='string'&&/^(\d+(?:\.\d+){3}):([1-9]\d{0,4})$/.exec(p.endpoint);
 const valid=trace.waf&&trace.virtual&&q.protocol==='tcp'&&typeof p.status==='string'&&Object.hasOwn(labels,p.status)&&
  typeof p.reason==='string'&&p.reason.trim()&&p.native_verified===false&&p.traffic_verified===false&&p.response_verified===false&&
  (listed?named(p.wide_ip)&&p.wide_ip.slice(8).toLowerCase().replace(/\.$/,'')===host&&named(p.pool):
   p.wide_ip===null&&p.pool===null)&&
  (resolved?typeof p.member==='string'&&/^\/Common\/[\w.-]+:[\w.-]+$/.test(p.member)&&endpoint&&
   endpoint[1]===q.destination&&Number(endpoint[2])<=65535&&
   (Number(endpoint[2])===q.port)===(p.status==='MATCHED_ENDPOINT'):p.member===null&&p.endpoint===null);
 detail.append(el('strong',valid?labels[p.status]:'Publication comparison unavailable'));
 if(valid){
  if(listed)detail.append(el('p','Wide IP · '+p.wide_ip),el('p','GTM A pool · '+p.pool));
  if(resolved)detail.append(el('p','GTM member · '+p.member),el('p','Configured endpoint · '+p.endpoint));
  detail.append(el('p',p.reason));
 }
 detail.append(el('p','No DNS response or health check was tested. An A record contains an address only.'));
 return detail;
}
function dnsSelection(trace){
 const d=trace.dns,detail=el('div');
 const labels={CANDIDATE:'Configured DNS listener',BLOCKED:'AFM stops DNS processing',UNRESOLVED:'DNS path unresolved'};
 const stopped=['AFM_DROP','AFM_REJECT'].includes(trace.outcome);
 if(d.native_verified!==false||d.traffic_verified!==false||d.response_verified!==false||
    !Object.hasOwn(labels,d.status)||!['udp','tcp'].includes(d.transport)||
    (d.status==='BLOCKED')!==stopped||typeof d.reason!=='string'||
    (d.profile!==null&&(typeof d.profile!=='string'||!d.profile.startsWith('/')))||
    (d.wide_ip_count!==null&&(!Number.isSafeInteger(d.wide_ip_count)||d.wide_ip_count<0||d.wide_ip_count>1024))||
    (d.status==='CANDIDATE'&&(!d.profile||d.wide_ip_count===null||firewallStops.includes(trace.outcome))))throw Error();
 detail.className='flowDns';
 detail.append(el('strong',labels[d.status]+' · '+d.transport.toUpperCase()));
 if(d.profile)detail.append(el('p','DNS profile · '+d.profile));
 if(d.wide_ip_count!==null)detail.append(el('p','Wide IP declarations in inventory · '+d.wide_ip_count));
 detail.append(el('p',d.reason),el('p','No DNS query was sent. Response and downstream delivery remain unverified.'));
 return detail;
}
// These are listener attachment names from the reviewed Rust trace. A
// configured default is not evidence of a cookie, client record or backend.
const servicePaths=new Set(['POOL','EMPTY_POOL','NO_CANDIDATES','NO_POOL','UNRESOLVED_POLICY','UNRESOLVED_POOL']);
const knownPersistence=new Set(['/Common/cookie','/Common/source_addr']);
function hasPersistence(trace){
 return Boolean(trace?.virtual&&servicePaths.has(trace.outcome)&&
  (trace.persistence?.length||trace.default_persistence||trace.fallback_persistence));
}
function persistenceSelection(trace){
 const {persistence:primary,default_persistence:marked,fallback_persistence:fallback,profiles}=trace;
 const detail=el('div');
 detail.className='flowPersistence';
 detail.append(el('strong','Persistence attachments'));
 // Avoid reflecting arbitrary configuration values. Do not infer a default
 // from list ordering or a single profile without an explicit default.
 const bounded=Array.isArray(primary)&&primary.length<=2&&new Set(primary).size===primary.length&&
  primary.every(name=>knownPersistence.has(name))&&
  (marked===null||primary.includes(marked))&&(fallback===null||knownPersistence.has(fallback))&&
  Array.isArray(profiles)&&profiles.length<64&&!trace.warnings.some(w=>w.includes('attachment details may be omitted'));
 if(!bounded&&trace.cookie_persistence?.status==='CONFIGURED'){
  detail.append(el('p','The default cookie profile is described below.'));
 }else if(!bounded&&trace.source_group?.status==='GROUPED'){
  detail.append(el('p','See the configured source key below. Other persistence settings require review.'));
 }else if(!bounded){
  detail.append(el('p','Persistence settings unresolved. Check custom profiles, duplicate attachments and missing references.'));
 }else if(!primary.length&&!fallback){
  detail.append(el('p','No primary or fallback shown on this listener.'));
 }else{
  detail.append(el('p','Primary · '+(primary.join(', ')||'none listed')));
  if(marked)detail.append(el('p','Explicit default · '+marked));
  else if(primary.length)detail.append(el('p','No unambiguous explicit default. Check the default setting on the listener.'));
  detail.append(el('p','Fallback · '+(fallback??'none listed')));
  if(fallback&&!primary.length)detail.append(el('p','Check the fallback without a primary attachment.'));
  if(primary.includes(fallback))detail.append(el('p','The fallback is also attached as a primary profile.'));
  if(primary.includes('/Common/cookie')||fallback==='/Common/cookie'){
   if(!profiles.includes('/Common/http'))detail.append(el('p','Check the HTTP profile for cookie persistence.'));
   if(profiles.includes('/Common/clientssl'))detail.append(el('p','Cookie handling assumes successful TLS termination.'));
  }
 }
 detail.append(el('p','Persistence records and member selection are unknown. This trace does not evaluate existing sessions or enforce access policies.'));
 return detail;
}
// Show configured translation addresses only. Never display a named object
// as an IP or try to resolve it outside the Rust trace.
function translationLiteral(value){
 if(typeof value!=='string'||value.length>64)return false;
 const match=/^([a-fA-F0-9.:]+)(?:%(0|[1-9]\d{0,4}))?$/.exec(value);
 if(!match||Number(match[2]??0)>65535)return false;
 const ip=match[1];
 if(!ip.includes(':')){
  const parts=ip.split('.');
  return parts.length===4&&parts.every(s=>/^(0|[1-9]\d{0,2})$/.test(s)&&Number(s)<256);
 }
 try{return new URL('http://['+ip+']/').hostname.startsWith('[')}catch{return false}
}
function translationMembers(members,resolved){
 const display=resolved===undefined?members:resolved;
 if(!Array.isArray(display)||display.length!==members.length||!display.every(translationLiteral))return false;
 if(new Set(display.map(value=>value.replace(/%0$/,''))).size!==display.length)return false;
 if(resolved===undefined)return true;
 // Mixed pools keep literal members in place. A resolved name cannot
 // silently change the address or route domain of another member.
 let named=false;
 for(const [i,member] of members.entries()){
  if(typeof member!=='string'||member.length>256)return false;
  if(member.startsWith('/')){
   named=true;
   if(!/^\/(?:[\w.-]+\/)+[\w.:%-]+$/.test(member))return false;
  }else{
   const [ip,rd='0']=resolved[i].split('%');
   if(!translationLiteral(member)||!addressMatches(member,ip,Number(rd)))return false;
  }
 }
 return named;
}
function snatSelection(trace,expand,rollback=false){
 const box=el('details'),snat=trace.snat;
 box.className='flowSnat';
 box.open=expand;
 box.append(el('summary',rollback?'Source address translation after modeled rollback':'Source address translation'));
 const {type,pool,addresses,configured_addresses:resolved}=snat;
 const simple=pool===undefined&&addresses===undefined&&resolved===undefined;
 if(type==='automap'&&simple){
  box.append(el('p','Mode · Automap'),el('p','Check eligible self IPs on the egress VLAN and the route back to them. No self IP was selected.'));
 }else if(type==='none'&&simple){
  box.append(el('p','Mode · None on this listener'),el('p','Check standalone SNAT rules. If the client address is preserved, replies to the client must return through BIG-IP.'));
 }else if(type==='snat'&&typeof pool==='string'&&pool.length<=256&&/^\/(?:[\w.-]+\/)+[\w.-]+$/.test(pool)){
  box.append(el('p','Mode · SNAT pool'),el('p','Pool · '+pool));
  const display=resolved===undefined?addresses:resolved;
  if(!Array.isArray(addresses)||!addresses.length){
   box.append(el('p','Translation unresolved. Check the pool reference and its members.'));
  }else if(addresses.length>64||trace.warnings.some(w=>w.includes('first 64 SNAT addresses'))){
   box.append(el('p','Translation unresolved. Check the complete SNAT pool inventory.'));
  }else if(!translationMembers(addresses,resolved)||trace.warnings.some(w=>w.includes('Repeated SNAT translation address'))){
   box.append(el('p','Translation unresolved. Check duplicate addresses, named translation objects and address syntax.'));
  }else{
   box.append(el('p','Configured addresses · '+display.length),el('p',display.slice(0,8).join(', ')));
   if(display.length>8){
    const more=el('details');
    more.append(el('summary','Remaining addresses · '+(display.length-8)),el('p',display.slice(8).join(', ')));
    box.append(more);
   }
   box.append(el('p','Check address families, route domains and the return route to these addresses. No pool address was selected.'));
  }
 }else box.append(el('p','Translation unresolved. Check the source translation type and pool.'));
 box.append(el('p','Live translation and return-path reachability are unknown.'));
 return box;
}
function hasSnat(trace){
 return Boolean(trace?.virtual&&trace.snat&&(servicePaths.has(trace.outcome)||trace.outcome==='FORWARD'));
}
// A configured next hop does not prove that a packet would reach the server.
// Keep the export, SNAT settings and any hypothetical member path separate.
function memberRoutes(trace,request){
 const {status,snat,reason,members}=trace.egress;
 const labels={GATEWAY:'Static route',CONNECTED:'Directly connected',NO_EXPORTED_ROUTE:'No matching route in export',
  UNSUPPORTED:'Unsupported route information',MISSING_NEXT_HOP:'Next hop unresolved',AMBIGUOUS:'Multiple possible paths',
  VLAN_MISSING:'VLAN missing',INGRESS_VLAN:'Path uses ingress VLAN'};
 const translations={AUTOMAP:'Automap',NONE:'No listener translation',POOL:'SNAT pool',UNRESOLVED:'Translation unresolved'};
 const path=s=>typeof s==='string'&&s.length<=512&&/^\/[\w./:-]+$/.test(s);
 const v6=request?.destination?.includes(':');
 const ip=s=>typeof s==='string'&&(v6?/^[23][\da-f]{3}:[\da-f:]+$/i:/^\d+(?:\.\d+){3}$/).test(s)&&translationLiteral(s);
 const box=el('details');box.className='flowEgress';box.open=true;
 box.append(el('summary','Routes to pool members'));
 const unavailable=()=>{
  box.append(el('p','Route comparison unavailable. Check the export and repeat the trace.'));
  return box;
 };
 if(!ip(request?.destination)||trace.egress.native_verified!==false||trace.egress.traffic_verified!==false||
    trace.egress.reachability_verified!==false||typeof reason!=='string'||
    typeof snat!=='string'||!Object.hasOwn(translations,snat)||
    snat!=='UNRESOLVED'&&trace.snat?.type!==({AUTOMAP:'automap',POOL:'snat',NONE:'none'})[snat]||
    snat==='POOL'&&(!Array.isArray(trace.snat.configured_addresses)||!trace.snat.configured_addresses.length||
     !trace.snat.configured_addresses.every(ip))||
    !trace.pool||!Array.isArray(members)||!members.length||members.length>128||
    members.length!==trace.members?.length||members.length!==trace.member_count)return unavailable();
 const rows=[];
 let ready=(snat==='AUTOMAP'||snat==='POOL')&&trace.health?.status!=='UNRESOLVED';
 for(const [i,m] of members.entries()){
  const configured=trace.members[i];
  if(!m||typeof m.status!=='string'||!Object.hasOwn(labels,m.status)||typeof m.reason!=='string'||
     m.member!==configured.member||m.address!==configured.address||!ip(m.address)||
     ![m.route,m.vlan,m.self_ip].every(s=>s===null||path(s))||m.gateway!==null&&!ip(m.gateway)||
     m.prefix!==null&&(!Number.isInteger(m.prefix)||m.prefix<0||m.prefix>(v6?128:32)))return unavailable();
  if(m.status==='GATEWAY'||m.status==='CONNECTED'){
   if(!m.vlan||!m.self_ip||m.prefix===null||
      (m.status==='GATEWAY'?(!m.route||!m.gateway):(m.route!==null||m.gateway!==null)))return unavailable();
  }else ready=false;
  const row=el('li');
  row.append(el('strong',m.address+' · '+labels[m.status]),el('span',m.member));
  if(m.route)row.append(el('span','Route · '+m.route));
  if(m.prefix!==null)row.append(el('span','Prefix length · /'+m.prefix));
  if(m.gateway)row.append(el('span','Next hop · '+m.gateway));
  if(m.vlan)row.append(el('span','VLAN · '+m.vlan));
  if(m.self_ip)row.append(el('span','Self IP · '+m.self_ip));
  row.append(el('span',m.reason));
  rows.push(row);
 }
 if(status!==(ready?'CONFIGURED':'REVIEW'))return unavailable();
 box.append(el('strong',ready?'Configured paths':'Review required'),el('p','SNAT · '+translations[snat]),el('p',reason));
 const list=el('ul');list.className='flowMembers';list.append(...rows.slice(0,4));box.append(list);
 if(rows.length>4){
  const more=el('details'),rest=el('ul');rest.className='flowMembers';rest.append(...rows.slice(4));
  more.append(el('summary','Remaining routes · '+(rows.length-4)),rest);box.append(more);
 }
 box.append(el('p','Missing export data does not prove traffic failure. No translation address was selected. Reachability and return traffic remain untested.'));
 return box;
}
function httpStack(stack){
 const invalid=()=>{throw Error('Invalid HTTP profile trace')};
 const complete=stack.status==='CONFIGURED';
 if(!complete&&stack.status!=='UNRESOLVED'||stack.native_verified!==false||
    stack.traffic_verified!==false||stack.tls_verified!==false||
    ![true,null].includes(stack.http_mrf_routing)||
    !['enabled','disabled',null].includes(stack.client_renegotiation)||
    typeof stack.reason!=='string'||!stack.reason||stack.reason.length>1024)invalid();
 const detail=el('details');
 detail.className='flowHttpStack';
 detail.open=true;
 detail.append(el('summary','HTTP and transport profiles'),
  el('p',complete?'Configured profile attachments':'Review profile attachments'));
 const stock={transport:['tcp','udp','fastL4'],http2:['http2'],oneconnect:['oneconnect'],router:['httprouter']};
 for(const side of ['client','server']){
  const row=stack[side];
  if(!row||typeof row!=='object'||Array.isArray(row)||
     complete&&row.transport!=='/Common/tcp')invalid();
  const description=[];
  for(const [name,label] of [['transport','Transport'],['http','HTTP'],['http2','HTTP/2'],['router','Router'],['oneconnect','OneConnect'],['ssl','TLS']]){
   const value=row[name];
   if(value===null)continue;
   if(typeof value!=='string'||value.length>512||!value.startsWith('/')||
      stock[name]&&!stock[name].some(p=>value==='/Common/'+p))invalid();
   description.push(label+' · '+value);
  }
  detail.append(el('strong',side==='client'?'Client connection':'Server connection'));
  if(!description.length)detail.append(el('p','No confirmed assignments'));
  else{
   const list=el('ul');
   list.className='flowRules';
   for(const line of description)list.append(el('li',line));
   detail.append(list);
  }
 }
 const {client,server}=stack;
 if(stack.client_renegotiation!==null&&!client.ssl||
    complete&&(client.http!==server.http||client.oneconnect!==server.oneconnect||
     server.http2&&!client.http2||
     client.http2&&(!client.ssl||!client.http||stack.client_renegotiation!=='disabled')))invalid();
 if(stack.client.ssl)detail.append(el('p','Client TLS renegotiation · '+(stack.client_renegotiation??'unspecified')));
 const mrf=stack.http_mrf_routing;
 if(mrf===true&&(!stack.client.router||!stack.server.router)||
    complete&&Boolean(stack.client.router&&stack.server.router)!==(mrf===true))invalid();
 detail.append(el('p','HTTP message routing · '+(mrf?'router on both sides':'unconfirmed')),
  el('p',stack.reason),el('p','No protocol negotiation or traffic was tested.'));
 return detail;
}

// Display only configured names. SNI is independent of the HTTP host, and
// even an exact literal match does not prove which certificate TMM will send.
function sniSelection(sni,requestName){
 const detail=el('details');
 detail.className='flowSni';
 detail.open=Boolean(requestName);
 const configured=sni.status==='CONFIGURED';
 const flag=value=>value===null?'unspecified':value?'yes':'no';
 const nullable=value=>[null,true,false].includes(value);
 const literal=name=>name.length<=253&&/[a-z]/i.test(name)&&
  name.split('.').every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
 const invalid=()=>{throw Error('SNI trace does not match the request')};
 if(!['CONFIGURED','UNRESOLVED'].includes(sni.status)||sni.native_verified!==false||
    sni.tls_verified!==false||sni.traffic_verified!==false||!nullable(sni.serverssl_use_sni)||
    typeof sni.reason!=='string'||!sni.reason||sni.reason.length>1024)invalid();
 detail.append(el('summary','TLS profile names (SNI)'));
 detail.append(el('p',requestName?'Requested name · '+requestName:'No TLS server name supplied'));
 const names=new Set();
 for(const side of ['client','server']){
  const rows=sni[side],hosts=new Set();
  if(!Array.isArray(rows)||rows.length>8)invalid();
  const defaults=rows.filter(r=>r.sni_default===true);
  const expected=configured&&defaults.length?defaults[0].profile:null;
  if(sni[side+'_default']!==expected||configured&&(defaults.length>1||
    rows.length>1&&!defaults.length||rows.some(r=>r.sni_require===true&&r.sni_default!==true)||
    rows.filter(r=>r.server_name===null).length>1))invalid();
  if(!rows.length)continue;
  detail.append(el('strong',side==='client'?'Client SSL':'Server SSL'));
  const list=el('ul');
  list.className='flowRules';
  for(const {profile,server_name:host,sni_default:primary,sni_require:required} of rows){
   if(typeof profile!=='string'||!profile.startsWith('/')||profile.length>512||names.has(profile)||
      !nullable(primary)||!nullable(required))invalid();
   names.add(profile);
   if(host!==null){
    if(typeof host!=='string'||!host||host.length>254||
       configured&&(!literal(host)||hosts.has(host.toLowerCase())))invalid();
    hosts.add(host.toLowerCase());
   }
   const row=el('li');
   row.append(el('b',profile),el('span',host??'No explicit server name'),
    el('span','Default · '+flag(primary)+' · Require SNI · '+flag(required)));
   list.append(row);
  }
  detail.append(list);
 }
 if(configured&&!names.size)invalid();
 const match=configured&&requestName?sni.client.find(r=>r.server_name?.toLowerCase()===requestName.toLowerCase()):null;
 if(sni.client_name_match!==(match?.profile??null))invalid();
 if(match)detail.append(el('p','Literal name match · '+match.profile));
 detail.append(el('p','Server-side SNI selection · '+flag(sni.serverssl_use_sni)),
  el('p',sni.reason),el('p','No handshake was performed. Check certificate coverage and upstream TLS on the intended service.'));
 return detail;
}

// Show only the bounded comparison from the worker. Never evaluate rule text
// or infer a pool from the listener default when the rule is unresolved.
function iruleSelection(trace){
 const data=trace.irule;
 const {status,rule,event,matched,condition,candidate_pool:pool,client_ssl:ssl}=data;
 const named=s=>typeof s==='string'&&s.length<=512&&/^\/[\w./:-]+$/.test(s);
 const conditions={ALWAYS:'Unconditional',HOST_EQUALS:'Exact HTTP host',PATH_PREFIX:'HTTP path prefix'};
 if(data.compiled!==false||data.executed!==false||data.native_verified!==false||data.traffic_verified!==false||
    typeof data.reason!=='string'||typeof ssl!=='boolean'||!trace.virtual||pool!==trace.pool||
    (rule!==null&&!named(rule)))throw Error();
 const detail=el('div');
 detail.className='flowIrule';
 if(status==='UNRESOLVED'){
  if(event!==null||condition!==null||matched!==null||pool!==null)throw Error();
  detail.append(el('strong','iRule routing unresolved'));
 }else{
  if(!['SELECTED','FALLTHROUGH'].includes(status)||matched!==(status==='SELECTED')||
     !['CLIENT_ACCEPTED','HTTP_REQUEST'].includes(event)||!named(rule)||!named(pool)||
     typeof condition!=='string'||!Object.hasOwn(conditions,condition)||
     (event==='CLIENT_ACCEPTED'&&condition!=='ALWAYS')||(condition==='ALWAYS'&&!matched)||
     !['POOL','NO_CANDIDATES','EMPTY_POOL'].includes(trace.outcome)||
     trace.irules?.length!==1||trace.irules[0]!==rule)throw Error();
  detail.append(el('strong',condition==='ALWAYS'?'Unconditional iRule pool action':
   matched?'iRule condition matched':'iRule condition missed · default pool'),
   el('p',event+' · '+conditions[condition]),el('p','Candidate pool · '+pool));
 }
 if(rule)detail.append(el('p','iRule · '+rule));
 detail.append(el('p',data.reason));
 if(ssl)detail.append(el('p','Client SSL is configured. No handshake was tested.'));
 detail.append(el('p','Static comparison only. Studio did not compile or execute Tcl, select a live member or send traffic.'));
 return detail;
}

const destinationModes={ENABLED:true,DISABLED:false,IMPLICIT:true,UNKNOWN:null};
function destinationSettings(trace,request,container){
 const d=trace.dnat;
 if(d.native_verified!==false||d.traffic_verified!==false||!Array.isArray(d.members)||
    !Object.hasOwn(destinationModes,d.address_mode)||!Object.hasOwn(destinationModes,d.port_mode)||
    destinationModes[d.address_mode]!==trace.translate_address||destinationModes[d.port_mode]!==trace.translate_port||
    typeof d.reason!=='string'||!d.reason)throw Error();
 if(d.status==='UNRESOLVED'&&!d.members.length){
  container.append(el('p','Destination unresolved. '+d.reason));
  return;
 }
 const port=n=>Number.isInteger(n)&&n>0&&n<=65535;
 if(d.status!=='CONFIGURED'||request?.protocol!=='tcp'||request.route_domain!==0||
    typeof trace.translate_address!=='boolean'||typeof trace.translate_port!=='boolean'||
    !translationLiteral(request.destination)||!port(request.port)||!Array.isArray(trace.members)||
    !d.members.length||d.members.length>128||d.members.length!==trace.members.length||
    d.members.length!==trace.member_count)throw Error();
 const state={ENABLED:'enabled',DISABLED:'disabled',IMPLICIT:'omitted (modeled on)'};
 container.append(el('p','Address · '+state[d.address_mode]+' / Port · '+state[d.port_mode]));
 const pair=(ip,n)=>(ip.includes(':')?'['+ip+']':ip)+':'+n;
 for(const [i,row] of d.members.entries()){
  const m=trace.members[i];
  if(!row.member||row.member!==m.member||row.address!==m.address||row.port!==m.port||
     !translationLiteral(row.configured_address)||!port(row.configured_port)||
     row.address!==(trace.translate_address?row.configured_address:request.destination)||
     row.port!==(trace.translate_port?row.configured_port:request.port))throw Error();
  const item=el('p');
  item.append(el('strong',row.member),el('br'),el('span',pair(row.configured_address,row.configured_port)+' → '),
   el('b',pair(row.address,row.port)));
  container.append(item);
 }
 container.append(el('p',d.reason));
}
function destinationCard(trace,request,title='Destination translation'){
 const box=el('details');
 box.className='flowDnat';
 box.open=true;
 box.append(el('summary',title),el('p','Member endpoint → modeled destination. No traffic was sent.'));
 destinationSettings(trace,request,box);
 return box;
}

function administrativeSettings(trace,title='Node and member settings'){
 const data=trace.availability;
 if(data?.health_verified!==false||data.traffic_verified!==false||data.native_verified!==false||
    !['CONFIGURED','UNRESOLVED'].includes(data.status)||!Array.isArray(data.members)||
    data.members.length>128||typeof data.reason!=='string')throw Error();
 const card=el('details');
 card.className='flowAvailability';
 card.open=data.members.length<=3;
 card.append(el('summary',title),el('p',data.reason));
 if(data.status==='UNRESOLVED'||!priorityKnown(trace)){
  card.append(el('p','Availability unresolved. Check the configured state of both the node and its pool member.'));
  return card;
 }
 if(data.members.length!==trace.members.length)throw Error();
 const list=el('div');
 list.setAttribute('role','list');
 for(const [i,row] of data.members.entries()){
  const member=trace.members[i],entry=el('p');
  entry.setAttribute('role','listitem');
  const scope=(name,label)=>{
   const session=row[name+'_session'],state=row[name+'_state'];
   if(![null,'user-enabled','user-disabled','monitor-enabled'].includes(session)||
      ![null,'user-up','user-down','up'].includes(state))throw Error();
   entry.append(el('span',label+' · session '+(session??'omitted')+' · state '+(state??'omitted')));
   return session==='user-disabled'||state==='user-down';
  };
  entry.append(el('strong',row.member));
  const node=scope('node','Node'),local=scope('member','Member');
  const source=node?(local?'BOTH':'NODE'):local?'MEMBER':null;
  if(member.member!==row.member||row.disabled_by!==source||row.candidate!==!source||member.admin_disabled!==!!source)throw Error();
  entry.append(el('span',({NODE:'Excluded by node',MEMBER:'Excluded by member',BOTH:'Excluded by both'})[source]||
   (member.priority_active?'Eligible if healthy':'Standby')));
  list.append(entry);
 }
 card.append(list,el('p','No live health, session or draining behavior was checked.'));
 return card;
}

function path(id,title,trace,comparePersistence=false,expandSnat=false,expandHealth=false,requestName,request){
 const box=el('section');
 box.id=id;
 box.append(el('strong',title));
 if(!trace){
  box.append(el('p','The merge failed. Correct the configuration before tracing the proposed path.'));
  return box;
 }
 const {outcome,virtual,pool,match}=trace;
 if(!Object.hasOwn(outcomes,outcome))throw Error();
 box.append(el('p',outcomes[outcome]));
 if(virtual)box.append(el('p','Virtual server · '+virtual));
 if(match)box.append(el('p','Destination /'+match.destination_prefix+' · source /'+match.source_prefix+
  (match.exact_port?' · exact port':' · any port')));
 if(outcome==='AMBIGUOUS'){
  const candidates=[...new Set([...trace.top_candidates,...trace.unresolved_listeners])];
  if(candidates.length)box.append(el('p','Possible listeners · '+candidates.join(', ')));
 }
 if(trace.firewall)box.append(firewallSelection(trace,request));
 else if(firewallStops.includes(outcome))throw Error();
 if(trace.http_stack)box.append(httpStack(trace.http_stack));
 if(trace.http_options!==undefined)box.append(httpOptionsPanel(trace));
 if(trace.sni)box.append(sniSelection(trace.sni,requestName));
 if(trace.dns)box.append(dnsSelection(trace));
 if(request?.dns_query||trace.dns_site)box.append(dnsSiteSelection(trace,request?.dns_query));
 if(trace.irule)box.append(iruleSelection(trace));
 if(trace.publication&&request)box.append(publicationSelection(trace,request));
 if(trace.policy)policyRules(box,trace);
 if(trace.access)box.append(accessSelection(trace.access));
 if(trace.waf)box.append(wafSelection(trace.waf));
 if(comparePersistence&&virtual&&servicePaths.has(outcome))box.append(persistenceSelection(trace));
 if(trace.cookie_persistence!==undefined)box.append(cookiePanel(trace));
 if(hasSnat(trace))box.append(snatSelection(trace,expandSnat));
 if(trace.dnat)box.append(destinationCard(trace,request));
 if(trace.egress)box.append(memberRoutes(trace,request));
 if(pool&&!trace.irule)box.append(el('p',(outcome==='UNRESOLVED_POOL'?'Missing pool':'Pool')+' · '+pool));
 if(Number.isSafeInteger(trace.member_count))poolMembers(box,trace);
 if(trace.availability)box.append(administrativeSettings(trace));
 if(trace.health)box.append(healthSelection(trace,expandHealth));
 if(trace.limits)box.append(connectionLimits(trace.limits,expandHealth));
 for(const warning of trace.warnings){
  if(trace.irule?.reason===warning||trace.egress?.reason===warning)continue;
  if(trace.health?.reason===warning||trace.limits?.reason===warning)continue;
  if(trace.dns?.reason===warning||trace.publication?.reason===warning||trace.sni?.reason===warning||trace.http_stack?.reason===warning||trace.http_options?.reason===warning)continue;
  if(trace.priority?.status==='UNKNOWN'&&trace.priority.reason===warning)continue;
  if(trace.waf?.status==='UNRESOLVED'&&trace.waf.reason===warning)continue;
  if(['EMPTY','UNRESOLVED'].includes(trace.access?.status)&&trace.access.reason===warning)continue;
  box.append(el('p',warning));
 }
 return box;
}

// Edits on the synthetic HTTP service get a separate, read-only
// trace. The original strict report alone controls rollback and exports.
async function boundEditFlow(original,base,proposal,undo,inspectFlow,port){
 const request={source:'192.0.2.8',destination:'198.51.100.101',port,protocol:'tcp'};
 const script=undo||original?.generated_rollback?.script;
 const [tx,baseline,change,inverse]=await Promise.all([inspectFlow(JSON.stringify(request)),digest(base),digest(proposal),script?digest(script):null]);
 const f=tx?.flow,q=f?.request;
 if(!q||Object.entries(request).some(([key,value])=>q[key]!==value)||q.route_domain!==0||
    q.method!==undefined||q.sni!==undefined||q.source_port!==undefined||q.down!==undefined||q.vlan!==''||q.hostname!==''||q.path!==''||q.query_supplied!==false)return null;
 for(const report of [original,tx]){
  const hashes=report?.change_report?.sha256;
  if(report?.strict!==true||report.mode!=='transaction'||report.applied!==false||report.native_verified!==false||
     report.target_version!=='17.5.1.6'||report.forward_status!=='PASS'||report.rollback_gate?.source!==(undo?'supplied':'generated')||
     hashes?.network!==null||hashes.baseline!==baseline||hashes.proposal!==change||hashes.rollback!==inverse)return null;
 }
 return f;
}
export async function editDestinationPanel(original,base,proposal,undo,inspectFlow,port){
 if(![80,443].includes(port))return null;
 const f=await boundEditFlow(original,base,proposal,undo,inspectFlow,port);
 if(!f?.after?.dnat||!f.before||f.rollback?.trace&&!f.rollback.trace.dnat)return null;
 const box=el('details'),list=el('ul');
 box.id='vEditDestination';box.open=true;box.className='siteDiagram';
 box.append(el('summary','Destination translation through the edit'),
  el('p','Synthetic request to 198.51.100.101:'+port+'. Each row shows the configured member endpoint → modeled server destination. No member was selected, no traffic was sent and no TLS handshake ran.'));
 for(const [i,t] of [f.before,f.after,f.rollback?.trace].entries()){
  const row=el('li');
  row.append(el('strong',['Before','Proposed',undo?'After supplied undo':'After generated undo'][i]));
  if(!t){
   if(undo||original.generated_rollback?.script||original.rollback_gate.verified!==false)return null;
   row.append(el('p','No modeled rollback path is available.'));
  }else{
   if(t.pool!=='/Common/qa_origin'||t.virtual!=='/Common/qa_vip'||t.member_count!==2)return null;
   if(t.dnat)destinationSettings(t,f.request,row);
   else if(i===0&&!/\btranslate-(?:address|port)\b/.test(base)&&t.translate_address===true&&t.translate_port===true){
    row.append(el('p','Both settings omitted. The model uses the configured member endpoints.'));
    for(const m of t.members)row.append(el('p',m.member+' · '+m.address+':'+m.port));
   }else return null;
  }
  list.append(row);
 }
 box.append(list);
 if(original.rollback_gate.verified===false){
  const warning=el('p',f.rollback?.trace?
   'The undo did not restore the starting configuration. Matching destinations alone cannot establish recovery.':
   'Supply the original translation settings and check the undo before relying on this change.');
  warning.className='siteWarning';box.append(warning);
 }
 return box;
}
export async function editHealthPanel(original,base,proposal,undo,inspectFlow){
 if(!undo)return null;
 const f=await boundEditFlow(original,base,proposal,undo,inspectFlow,80);
 if(!f)return null;
 const paths=[f.before,f.after,f.rollback?.trace];
 if(paths.some(p=>p?.pool!=='/Common/qa_origin'||p.virtual!=='/Common/qa_vip'||!p.health)||
    f.before.health.mode!=='SINGLE'||f.before.health.monitors[0]!=='/Common/http')return null;
 const back=f.rollback.trace.health;
 const differs=back.status==='DISABLED'||back.status==='OMITTED'||
  back.status==='MODELED'&&(back.mode!=='SINGLE'||back.monitors[0]!=='/Common/http');
 if(differs&&(f.rollback.matches_modeled_path!==false||original.rollback_gate.verified!==false))return null;
 const box=el('details'),list=el('ul');
 box.id='vEditHealth';box.open=true;box.className='siteDiagram';
 box.append(el('summary','Monitor settings through the supplied undo'),
  el('p','Synthetic request to 198.51.100.101:80. No check ran against a live member.'));
 for(const [index,path] of paths.entries()){
  const row=el('li'),h=path.health;
  const label=h.status==='MODELED'?h.required+' of '+h.monitors.length+' · '+h.monitors.join(', '):
   {UNRESOLVED:'Rule unresolved',OMITTED:'Monitor omitted',DISABLED:'Checks disabled'}[h.status];
  row.append(el('strong',['Before','Proposed','After supplied undo'][index]),el('span',label),healthSelection(path,false));
  list.append(row);
 }
 box.append(list);
 const note=el('p',differs?'The undo did not restore the original HTTP monitor. Restore /Common/http and verify the full change again.':
  'Compare the original and final rules. Only the full rollback check can establish modeled restoration.');
 if(differs)note.className='siteWarning';
 box.append(note);
 return box;
}
export async function mountFlow(panel,{draft,original,current,inspectFlow,recordedRejection=false,rejectionRisk=false}){
 // Use this review's explicit generator endpoint or a byte-identical example.
 // Never infer defaults from a customer's object naming scheme.
 let sample=null,snatExample=false,edge=null,health=null,dnswaf=null,iroute=null,gateway=null,fireports=null,methods=null;
 const webPublication=draft.proposal.includes('ltm virtual /Common/waf91_vip ')&&draft.proposal.includes('gtm wideip a ');
 const site=draft.proposal.includes('/Common/site91_vip ')||draft.proposal.includes('/Common/site91_listener_');
 let sites,sourceMask;
 const edgeService=draft.proposal.includes('/Common/edge91_vip ')||draft.proposal.includes('/Common/orders91_vip ');
 if(webPublication||edgeService||site||draft.proposal.match(/^ltm virtual /gm)?.length===1){
  try{
   if(draft.snatSample){
    sample=draft.snatSample;
    snatExample=true;
   }else if(draft.proposal.includes('ltm node /Common/edge91_a ')){
    const {adminForInputs}=await import('./rc91-availability-builder.mjs');
    sample=adminForInputs(draft.baseline,draft.proposal,draft.profile)?.request;
   }else if(/ltm virtual \/Common\/(?:gw91|vsix91)_vip /.test(draft.proposal)){
    const {gatewayForInputs}=await import('./rc91-gateways-builder.mjs');
    gateway=gatewayForInputs(draft.baseline,draft.proposal,draft.profile);
    sample=gateway?.request;
   }else if(draft.proposal.includes('ltm virtual /Common/ir91_vip ')){
    const {irouteForInputs}=await import('./rc91-iroutes-builder.mjs');
    iroute=irouteForInputs(draft.baseline,draft.proposal,draft.profile);
    sample=iroute?.request;
   }else if(webPublication){
    const {dnswafForInputs}=await import('./rc91-dnswaf-builder.mjs');
    dnswaf=dnswafForInputs(draft.baseline,draft.proposal,draft.profile);
    sample=dnswaf?.request;
   }else if(edgeService){
    const {edgeForInputs}=await import('./rc91-edge-builder.mjs');
    edge=edgeForInputs(draft.baseline,draft.proposal,draft.profile);
    sample=edge?.request;
   }else if(site){
    const {sitesForInputs}=await import('./rc91-sites-builder.mjs');
    sites=sitesForInputs(draft.baseline,draft.proposal,draft.profile);
    sample=sites?.request;
   }else if(/ltm virtual \/Common\/(h2lab|h2r|h2extra|h2mode|fplab)_vip /.test(draft.proposal)){
    const {h2ForInputs}=await import('./rc91-h2-builder.mjs');
    sample=h2ForInputs(draft.baseline,draft.proposal,draft.profile)?.request;
   }else if(draft.proposal.includes('/Common/sni91_vip ')||draft.proposal.includes('/Common/tls91_vip ')){
    const {sniForInputs}=await import('./rc91-sni-builder.mjs');
    sample=sniForInputs(draft.baseline,draft.proposal,draft.profile)?.request;
   }else if(draft.proposal.includes('/Common/path91_vip ')){
    const {accessForInputs}=await import('./rc91-access-builder.mjs');
    sample=accessForInputs(draft.baseline,draft.proposal,draft.profile)?.request;
   }else if(draft.proposal.includes('/Common/health91_vip ')){
    const {healthForInputs}=await import('./rc91-health-builder.mjs');
    health=healthForInputs(draft.baseline,draft.proposal,draft.profile);
    sample=health?.request;
   }else if(draft.proposal.includes('/Common/tier91_vip ')){
    const {tierDraftForText}=await import('./rc91-priority-builder.mjs');
    if(tierDraftForText(draft.proposal))sample={destination:'198.51.100.95',port:80};
   }else if(draft.proposal.includes('/Common/method91_vip ')){
    const {methodsForInputs}=await import('./rc91-methods-builder.mjs');
    methods=methodsForInputs(draft.baseline,draft.proposal,draft.profile);
    sample=methods?.request;
   }else if(draft.proposal.includes('/Common/route91_vip ')){
    const {routeForText}=await import('./rc91-routing-builder.mjs');
    sample=routeForText(draft.proposal)?.request;
   }else if(draft.proposal.includes('/Common/waf91_vip ')){
    const {wafForText}=await import('./rc91-waf-builder.mjs');
    sample=wafForText(draft.proposal)?.request;
   }else if(draft.proposal.includes('/Common/ports91_vip ')){
    const {fireportsForInputs}=await import('./rc91-fireports-builder.mjs');
    fireports=fireportsForInputs(draft.baseline,draft.proposal,draft.profile);
    sample=fireports?.request;
   }else if(draft.proposal.includes('/Common/fw91_')){
    const {firewallForText}=await import('./rc91-firewall-builder.mjs');
    sample=firewallForText(draft.proposal)?.request;
   }else if(draft.proposal.includes('/Common/stick91_service ')){
    const {persistenceForText}=await import('./rc91-persistence-builder.mjs');
    sourceMask=sourceMaskForInputs(draft.baseline,draft.proposal,draft.profile);
    sample=sourceMask?.request??cookieForInputs(draft.baseline,draft.proposal,draft.profile)?.request??
     httpOptionsForInputs(draft.baseline,draft.proposal,draft.profile)?.request??
     persistenceForText(draft.proposal)?.request;
   }else if(draft.proposal.includes('/Common/snat91_service ')){
    const {snatForText}=await import('./rc91-snat-builder.mjs');
    sample=snatForText(draft.proposal)?.request;
    snatExample=Boolean(sample);
   }
  }catch{/* A missing example catalog leaves the ordinary sample endpoint. */}
  if(!current())return;
 }
 const fields=el('div'),optional=el('div'),protocol=el('select');
 fields.className='flowFields';
 optional.className='flowFields flowOptional';
 function field(group,key,title,value='',node=el('input')){
  const label=el('label',title);
  node.id='vFlow'+key;
  node.autocomplete='off';node.spellcheck=false;
  node.value=value;
  label.append(node);group.append(label);
  return node;
 }
 const source=field(fields,'Source','Source IP',sample?.source??'192.0.2.25');
 let second;
 if([draft.baseline,draft.proposal].some(text=>/\bltm\s+persistence\s+source-addr\s+/.test(text))){
  second=field(fields,'Second','Second client IPv4 (optional)',sourceMask?.second);
  second.placeholder='203.0.113.91';second.oninput=clear;
 }
 const destination=field(fields,'Destination','Destination IP',sample?.destination??'198.51.100.91');
 const port=field(fields,'Port','Destination port',sample?.port??'443');
 port.inputMode='numeric';
 for(const name of ['tcp','udp','sctp'])protocol.add(new Option(name.toUpperCase(),name));
 field(fields,'Protocol','Protocol',sample?.protocol==='udp'?'udp':'tcp',protocol);
 const sourcePort=field(optional,'SourcePort','Source port',sample?.source_port);
 sourcePort.inputMode='numeric';
 sourcePort.placeholder='1–65535';
 const vlan=field(optional,'Vlan','Ingress VLAN',gateway?.request.vlan);
 vlan.placeholder='/Common/frontend';
 const sni=field(optional,'Sni','TLS server name (SNI)',sample?.sni);
 sni.placeholder='shop.example.invalid';
 const method=el('select');
 method.add(new Option('Unspecified',''));
 for(const verb of ['GET','POST','PUT','DELETE','PATCH','HEAD','OPTIONS','QATEST','REPORT'])method.add(new Option(verb,verb));
 field(optional,'Method','HTTP method',sample?.method??'',method);
 const hostname=field(optional,'Hostname','HTTP hostname',sample?.hostname);
 hostname.placeholder='shop.example.invalid';
 const uri=field(optional,'Uri','Request URI',sample?.uri);
 uri.placeholder='/checkout';
 sni.disabled=method.disabled=hostname.disabled=uri.disabled=protocol.value!=='tcp';
 const extension=el('p','A match on an extension method does not establish acceptance by the WAF, HTTP profile or application.');
 const updateExtension=()=>{extension.hidden=method.disabled||!['QATEST','REPORT'].includes(method.value)};
 extension.id='vMethodCaution';updateExtension();
 const button=el('button','Trace request'),status=el('p'),output=el('div');
 button.id='vFlowRun';button.type='button';
 status.id='vFlowStatus';status.setAttribute('role','status');
 output.id='vFlowResult';
 panel.append(el('p',second?'Compare source keys for two IPv4 clients on the same listener. Only the source address changes for the second trace. Clear the second address to trace one client.':
  'Compare a new connection before and after this merge. Replace the sample IPs as needed. For route domain 8, for example, append %8 to both IPs.'),
  fields,el('p','Optional fields · Include a source port when a firewall rule checks it. Use a full VLAN path for restricted listeners. Use synthetic HTTP values without secrets.'),
  optional,extension,el('p','No packets are sent. This model cannot verify live health, TLS, persistence, security enforcement or which member receives traffic. It does not run iRules. Your configuration review stays separate.'),
  button,status,output);
 let revision=0;
 const dns=[draft.proposal,draft.baseline].some(text=>/\bgtm\s+wideip\s+a\s+/.test(text))?
  mountDnsQuery({panel,button,sample,https:sites?.https,clear,run(q){
   if(!current())return;
   sourcePort.value=vlan.value=sni.value=method.value='';
   source.value=q.source;destination.value=q.destination;port.value=q.port;
   protocol.value=q.protocol;hostname.value=q.hostname;uri.value=q.uri;
   clear();button.click();
  }}):null;
 function request(){
  const tcp=protocol.value==='tcp';
  const input=sourcePort.value.trim();
  return {source:source.value.trim(),destination:destination.value.trim(),
   ...dns?.read(),
   ...(input?{source_port:/^[0-9]+$/.test(input)?Number(input):0}:{}),
   port:/^[0-9]+$/.test(port.value)?Number(port.value):0,protocol:protocol.value,vlan:vlan.value.trim(),
   ...(tcp&&sni.value.trim()?{sni:sni.value.trim()}:{}),
   ...(tcp&&method.value?{method:method.value}:{}),
   hostname:tcp?hostname.value.trim():'',uri:tcp?uri.value:''};
 }
 function clear(){
  revision++;
  sni.disabled=method.disabled=hostname.disabled=uri.disabled=protocol.value!=='tcp';
  updateExtension();
  output.replaceChildren();
  status.textContent='Request changed. Trace again to see the new path.';
 }
 for(const field of [source,sourcePort,destination,port,protocol,vlan,sni,method,hostname,uri])field.oninput=clear;
 if(methods){
  const presets=el('div'),actions=el('div');
  presets.id='vMethodsProbes';actions.className='flowFields';
  presets.append(el('p','Compare methods on this path. Each button changes only the method and traces locally.'),actions);
  for(const choice of ['POST','GET','']){
   const run=el('button',choice?'Trace '+choice:'Omit method');
   run.id='vMethodsTrace'+(choice||'Omit');run.type='button';
   run.onclick=()=>{
    if(button.disabled||!current()||method.disabled)return;
    method.value=choice;clear();button.click();
   };
   actions.append(run);
  }
  protocol.addEventListener('input',()=>{presets.hidden=protocol.value!=='tcp'});
  panel.insertBefore(presets,button);
 }
 if(dnswaf||iroute||gateway||fireports){
  const name=fireports?'Fireports':gateway?'Gateway':iroute?'Iroute':'Dnswaf';
  const examples=(fireports??gateway??iroute??dnswaf).samples;
  const presets=el('div'),target=el('select'),load=el('button','Trace sample');
  presets.id='v'+name+'Probes';load.type='button';load.id='v'+name+'Probe';
  for(const row of examples)target.add(new Option(row.label,row.id));
  field(presets,name+'Target','Sample request',examples[0].id,target);
  presets.append(el('p',fireports?'Trace sample resets the fields. Changing the destination port can select a different listener before the firewall check.':
   gateway?'Trace sample resets the fields. Compare the same client on each ingress VLAN, then check the routes to both pool members.':
   iroute?'Trace sample replaces the request fields. Studio compares literal configuration only. No Tcl is compiled or executed.':
   'Trace sample replaces the request fields. Web samples target the local listener directly. DNS samples check only the resolver connection to each listener.'),load);
  load.onclick=()=>{
   if(button.disabled||!current())return;
   const q=examples.find(row=>row.id===target.value)?.request;
   if(!q)return;
   dns?.reset();
   sourcePort.value=q.source_port??'';sni.value='';vlan.value=q.vlan??'';
   source.value=q.source;destination.value=q.destination;port.value=q.port;
   protocol.value=q.protocol;method.value=q.method??'';hostname.value=q.hostname;uri.value=q.uri;
   clear();button.click();
  };
  target.onchange=()=>{clear();status.textContent='Choose Trace sample to use the selected request.'};
  panel.insertBefore(presets,fields);
 }
 if(edge){
  const presets=el('div'),target=el('select'),actions=el('div');
  presets.id='vEdgeProbes';
  actions.className='flowFields';
  for(const [key,name] of [['web','Web'],['udp','DNS over UDP'],['tcp','DNS over TCP']])
   target.add(new Option(name+' · port '+edge[key].port,key));
  field(presets,'EdgeTarget','Trace a configured listener','web',target);
  presets.append(el('p','Choose a source to replace the request fields and trace it. DNS sources represent resolvers, which may differ from the web client.'),actions);
  function selectEndpoint(){
   const endpoint=edge[target.value];
   dns?.reset();
   sourcePort.value=vlan.value=method.value='';
   destination.value=endpoint.destination;port.value=endpoint.port;protocol.value=endpoint.protocol;
   sni.value=target.value==='web'?sample.sni??'':'';
   hostname.value=target.value==='web'?sample.hostname:'';
   uri.value=target.value==='web'?sample.uri:'';
   clear();
  }
  for(const [index,ip] of edge.clients.entries()){
   const probe=el('button','Trace '+ip);
   probe.type='button';probe.id=index?'vEdgeSecond':'vEdgeFirst';
   probe.onclick=()=>{
    if(button.disabled||!current())return;
    source.value=ip;selectEndpoint();button.click();
   };
   actions.append(probe);
  }
  target.onchange=()=>{selectEndpoint();status.textContent='Choose a source to trace this listener.'};
  panel.insertBefore(presets,fields);
 }
 button.onclick=async()=>{
  if(button.disabled)return;
  output.replaceChildren();
  const token=++revision;
  let q;
  try{q=request()}catch(error){status.textContent=error.message;return}
  const raw=JSON.stringify(q),client=second?.value.trim();
  if(client&&(q.source===client||![q.source,client].every(ip=>/^\d+\.\d+\.\d+\.\d+$/.test(ip)))){
   status.textContent='Use two distinct IPv4 addresses or clear the second client.';
   return;
  }
  const fresh=()=>{
   try{return token===revision&&current()&&second?.value.trim()===client&&JSON.stringify(request())===raw}
   catch{return false}
  };
  if(!current()){
   status.textContent='The merge changed. Verify it again before tracing.';
   return;
  }
  button.disabled=true;
  status.textContent='Tracing locally…';
  try{
   const tx=await inspectFlow(raw);
   if(!fresh())return;
   const input=tx.findings?.find(f=>f.source==='flow'&&f.code==='INPUT');
   if(input){
    status.textContent=input.message;
    return;
   }
   if(!await matches(draft,original,tx,q))throw Error();
   if(!fresh())return;
   const f=tx.flow;
   let comparison;
   if(client&&f.after&&!recordedRejection&&!rejectionRisk){
    const query={...q,source:client};
    const next=await inspectFlow(JSON.stringify(query));
    if(!fresh())return;
    if(next.findings?.some(row=>row.source==='flow'&&row.code==='INPUT')){
     status.textContent='Check the second IPv4 address and retry.';
     return;
    }
    if(!await matches(draft,original,next,query)||!next.flow.after)throw Error();
    if(!fresh())return;
    comparison=next.flow;
   }
   const cards=el('div');
   cards.className='flowPaths';
   const comparePersistence=hasPersistence(f.before)||(!recordedRejection&&!rejectionRisk&&hasPersistence(f.after));
   const changedSnat=hasSnat(f.before)&&hasSnat(f.after)&&f.changed_fields.includes('snat');
   const expandSnat=snatExample||(!recordedRejection&&!rejectionRisk&&changedSnat);
   const before=path('vFlowBefore','Before',f.before,comparePersistence,expandSnat,false,q.sni,f.request);
   cards.append(before);
   if(recordedRejection||rejectionRisk){
    const blocked=el('section');
    blocked.id='vFlowAfter';
    const reason=recordedRejection?'The lab VE rejected this exact proposal.':'The offline model predicts a rejection.';
    blocked.append(el('strong','Proposed'),el('p',reason+' Correct it and verify again before tracing a proposed path.'));
    cards.append(blocked);
    output.append(cards);
    status.textContent=states.NOT_RUN;
    return;
   }
   const after=path('vFlowAfter','Proposed',f.after,comparePersistence,expandSnat,Boolean(health),q.sni,f.request);
   cards.append(after);
   for(const [key,card] of [['before',before],['after',after]]){
    if(f[key]?.http_options&&!f.review)throw Error();
    if(!f[key]?.source_group&&!comparison?.[key]?.source_group)continue;
    if((f[key]?.source_group&&!f.review)||(comparison?.[key]?.source_group&&!comparison.review))throw Error();
    const group=sourceGroupPanel(f[key],f.request.source,comparison?.[key],comparison?.request.source);
    if(group)card.append(group);
   }
   if(comparison&&!f.after.source_group&&!comparison.after.source_group)
    after.append(el('p','No comparable source profile was found for these clients.'));
   output.append(cards);
   if(f.after&&typeof f.rollback?.matches_modeled_path==='boolean'){
    output.append(el('p',f.rollback.matches_modeled_path?
     'The modeled rollback path matches the original for this request only. This cannot establish full restoration.':
     'The modeled rollback path differs from the original for this request. Review the inverse.'));
    if(f.rollback.trace?.firewall){
     const detail=el('details');
     detail.append(el('summary','Modeled firewall rules after rollback'),firewallSelection(f.rollback.trace,f.request));
     output.append(detail);
    }
    if(f.rollback.trace?.waf){
     const detail=el('details');
     detail.append(el('summary','Modeled WAF selection after rollback'),wafSelection(f.rollback.trace.waf));
     output.append(detail);
    }
    const restored=f.rollback.trace;
    if(restored?.http_options&&f.changed_fields.includes('http_options'))
     output.append(httpOptionsPanel(restored,'HTTP profile settings after modeled rollback'));
    if(restored?.availability&&f.changed_fields.includes('availability'))
     output.append(administrativeSettings(restored,'Administrative settings after modeled rollback'));
    if(restored?.dnat)output.append(destinationCard(restored,f.request,'Destination translation after modeled rollback'));
    if(restored?.limits&&f.changed_fields.includes('limits')){
     const detail=el('details');
     detail.append(el('summary','Connection settings after modeled rollback'),connectionLimits(restored.limits,true));
     output.append(detail);
    }
    if(restored?.health&&f.changed_fields.includes('health')){
     const detail=el('details');
     detail.append(el('summary','Pool checks after modeled rollback'),healthSelection(restored,true));
     output.append(detail);
    }
    if(restored?.dns){
     const detail=el('details');
     detail.append(el('summary','DNS listener after modeled rollback'),dnsSelection(restored));
     if(f.request.dns_query)detail.append(dnsSiteSelection(restored,f.request.dns_query));
     output.append(detail);
    }
    if(restored?.access){
     const detail=el('details');
     detail.append(el('summary','Access policy after modeled rollback'),accessSelection(restored.access));
     output.append(detail);
    }
    if(hasSnat(restored)&&expandSnat)output.append(snatSelection(restored,false,true));
    if(restored?.virtual&&servicePaths.has(restored.outcome)&&(comparePersistence||hasPersistence(restored))){
     const detail=el('details');
     detail.append(el('summary','Persistence attachments after modeled rollback'),persistenceSelection(restored));
     if(restored.cookie_persistence!==undefined)detail.append(cookiePanel(restored));
     output.append(detail);
    }
   }
   status.textContent=states[f.status]+(f.after&&f.review?' · review the trace':'');
  }catch{
   if(fresh())status.textContent='Could not confirm this request against the reviewed merge. Check inputs and retry on localhost or HTTPS.';
  }finally{
   button.disabled=false;
   if(token===revision&&!fresh())status.textContent='Inputs changed. Repeat verification and trace again.';
  }
 };
}
