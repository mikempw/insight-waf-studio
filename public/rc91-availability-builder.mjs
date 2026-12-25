// Fixed service edits and complete staged batches have different inputs.
// Only complete batches can match recorded command validation.
import {availabilityEdit,availabilityVectors} from './rc91-availability-vectors.mjs';
import {adminFlagsExamples} from './rc91-adminflags-examples.mjs';
import {modeledBaseline} from './merge-generator.mjs';
const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
const actions={
 disable:['Disable new sessions','Change session to user-disabled and keep the configured state.','offline'],
 down:['Set state down','Change state to user-down and leave the session setting in place.','disable'],
 offline:['Force offline','Set session user-disabled and state user-down together.','disable'],
 inverse:['Force offline and restore','Restore both original values in a separate undo check.','wrong'],
 wrong:['Incomplete undo','Restoring session alone leaves state user-down. Restore both original settings.','inverse'],
 monitor:['Monitor session value','Check a monitor status as an input. A reported status may be unsuitable for configuration.','disable'],
 runtime:['Reported up state','Check the runtime spelling up separately from the configured user-up state.','down'],
 'invalid-session':['Session spelling','Compare disabled with the explicit session setting user-disabled.','disable'],
 'invalid-state':['State spelling','Compare disabled with the explicit state setting user-down.','down']
};
const contexts={
 setup:['Initial service only','Create the two nodes, priority pool and HTTP listener in one lab transaction.'],
 'wrong-port':['Wrong member port','The pool uses port 8443. The proposed edit targets 8444.','member-disable'],
 'missing-node':['Missing node','This service has nodes A and B. The proposed edit refers to another node.','node-disable'],
 'both-disabled':['Disable both members','Both pool members have sessions disabled. Check the service impact before relying on the change.','member-disable'],
 'both-down':['Set both nodes down','Both nodes become unavailable to their pool members. Check other pools using the same nodes.','node-down'],
 mixed:['Force both offline at different levels','Node A and member B are forced offline. This removes both options for new connections.','node-offline'],
 parent:['Offline node, enabled member','The member setting alone cannot restore its parent node.','child'],
 child:['Offline member, enabled node','The node setting alone cannot restore this member.','parent']
};
const rows=new Map(availabilityVectors().map(({id,commands})=>{
 const [family,...parts]=id.split('-'),key=parts.join('-');
 const subject=['member','node'].includes(parts[0])?parts[0]:null;
 const [title,description,compare]=subject?actions[parts.slice(1).join('-')]:contexts[key];
 const label=subject?(subject==='node'?'Node A':'Member A')+' · '+title:title;
 const scope=subject==='node'?'A node setting can affect every pool that references it. ':
  subject==='member'?'This member setting applies to A on port 8443 in qa_origin. ':'';
 const alternative=compare?family+'-'+(subject?subject+'-':'')+compare:null;
 return [id,{id,family,key,subject,label,note:scope+description,alternative,commands}];
}));
const batches=new Map([...rows.values()].map(row=>[row.commands.join('\n'),row]));
export function availabilityDraft(id,mode){
 const row=rows.get(id);
 if(!row||!['batch','edit'].includes(mode))throw Error('Select a service and check.');
 const edit=mode==='edit'?availabilityEdit(id):null;
 return Object.freeze({id,mode,note:row.note,base:edit?.base??'',proposal:edit?.change??row.commands.join('\n'),
  undo:edit?.rollback??'',setup:row.commands.slice(0,8).join('\n'),request:edit?.request??null});
}
export function availabilityBatch(text){
 const row=batches.get(text.replaceAll('\r\n','\n').replace(/\n$/,''));
 if(!row)return null;
 return {note:row.note,incomplete:row.key.endsWith('-wrong'),unavailable:['both-disabled','both-down','mixed'].includes(row.key),
  disabled:/-(disable|down|offline|wrong)$/.test(row.key)||['parent','child'].includes(row.key)};
}

export function mountAvailabilityBuilder(root,{pending,apply}){
 const settings=el('div');
 settings.className='stackSettings';
 function field(suffix,title){
  const label=el('label',title),select=el('select');
  select.id='vAvailability'+suffix;label.append(select);settings.append(label);
  return select;
 }
 const family=field('Family','HTTP service'),mode=field('Mode','Check'),choice=field('Case','Administrative change');
 family.add(new Option('IPv4','four'));family.add(new Option('IPv6','six'));
 mode.add(new Option('Edits only','edit'));mode.add(new Option('Setup and edits','batch'));
 const guidance=el('p'),preview=el('details'),prior=el('pre'),proposal=el('pre'),reverse=el('div');
 const button=el('button'),alternative=el('button'),errors=el('p');
 guidance.id='vAvailabilityNote';guidance.setAttribute('role','status');errors.setAttribute('role','alert');
 button.id='vAvailabilityRun';alternative.id='vAvailabilityCompare';
 button.type=alternative.type='button';
 alternative.className='secondary';
 proposal.id='vAvailabilityChange';
 prior.id='vAvailabilityBase';
 reverse.id='vAvailabilityUndo';
 preview.append(el('summary','Review the starting service'),prior);
 root.replaceChildren(el('p','A has priority 10 and B has priority 5. With a minimum of one active member, which is eligible if both are healthy?'),
  settings,guidance,preview,proposal,reverse,alternative,button,errors);
 function render(){
  errors.textContent='';
  const row=rows.get(choice.value),edit=mode.value==='edit',setup=row.key==='setup';
  const draft=availabilityDraft(row.id,setup?'batch':mode.value);
  prior.textContent=draft.base||draft.setup;
  proposal.textContent=edit&&!setup?draft.proposal:row.commands.slice(8).join('\n');proposal.hidden=setup;
  guidance.textContent=row.note+' '+(edit?'Use the synthetic starting configuration. No VE result transfers to these edits.':
   'Only the full setup and edits can match a recorded VE check. This cannot verify a separate undo.');
  reverse.hidden=!draft.undo;
  reverse.replaceChildren(el('strong','Supplied undo'),el('pre',draft.undo));
  alternative.hidden=!row.alternative;
  alternative.textContent=row.alternative?'Preview '+rows.get(row.alternative).label:'';
  button.textContent=edit?(draft.undo?'Check supplied undo':'Verify edits offline'):'Verify batch offline';
  button.disabled=setup&&edit;
  if(button.disabled)errors.textContent='Choose Setup and edits to check the initial service.';
  return draft;
 }
 function populate(key){
  choice.replaceChildren();
  for(const [kind,title] of [['member','Pool member'],['node','Node'],[null,'Combined changes and dependencies']]){
   const group=el('optgroup');group.label=title;
   for(const row of rows.values())if(row.subject===kind&&row.family===family.value)
    group.append(new Option(row.label,row.id));
   choice.append(group);
  }
  choice.value=family.value+'-'+key;
  render();
 }
 family.onchange=()=>{pending();populate(rows.get(choice.value).key)};
 mode.onchange=choice.onchange=()=>{pending();render()};
 alternative.onclick=()=>{
  const id=rows.get(choice.value).alternative;
  if(!id)return;
  pending();choice.value=id;render();choice.focus();
 };
 button.onclick=async()=>{
  if(button.disabled)return;
  const draft=render();
  button.disabled=true;
  try{await apply(draft)}
  catch{errors.textContent='Could not check the service. Reload the example and retry.'}
  finally{button.disabled=false}
 };
 populate('member-disable');
}

async function digest(value){
 const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value));
 return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}
function bound(tx,hashes,source){
 const sha=tx?.change_report?.sha256;
 return tx?.mode==='transaction'&&tx.strict===true&&tx.native_verified===false&&tx.applied===false&&
  tx.cancelled===false&&tx.target_version==='17.5.1.6'&&['PASS','REVIEW'].includes(tx.forward_status)&&
  tx.rollback_gate?.source===source&&sha?.network===null&&sha.baseline===hashes[0]&&
  sha.proposal===hashes[1]&&sha.rollback===hashes[2];
}
function suppliedUndo(tx,id){
 const report=tx.change_report,m=tx.manual_rollback;
 const gate=g=>g?.source==='supplied'&&g.required===true&&g.status==='VERIFIED'&&g.verified===true;
 const expected=id.includes('-node-')?'ltm node /Common/qa_backend_a':'ltm pool /Common/qa_origin';
 return id.endsWith('-inverse')&&gate(tx.rollback_gate)&&gate(report.rollback?.gate)&&tx.status==='PASS'&&
  tx.forward_status==='PASS'&&report.status==='PASS'&&tx.finding_count===0&&tx.findings?.length===0&&
  report.coverage_gaps===0&&report.rollback.manual==='PASS'&&report.rollback.residual_count===0&&
  m?.status==='PASS'&&m.matches_baseline===true&&m.coverage?.gap_count===0&&m.residual_objects?.length===0&&
  m.steps?.length===1&&m.steps[0].action==='modify'&&m.steps[0].object===expected&&m.steps[0].status==='STAGED';
}

// Each fixed example explicitly configures both fields at both levels. The
// trace describes administrative eligibility, never live connection state.
function configuration(path){
 const a=path?.availability,p=path?.priority;
 if(path?.virtual!=='/Common/qa_vip'||path.pool!=='/Common/qa_origin'||path.member_count!==2||
    a?.native_verified!==false||a.health_verified!==false||a.traffic_verified!==false||
    a.status!=='CONFIGURED'||a.members?.length!==2||path.members?.length!==2||
    p?.native_verified!==false||p.status!=='MODELED'||p.min_active_members!==1)return null;
 const entries=[];
 for(const [index,member] of a.members.entries()){
  const key=index?'b':'a',m=path.members[index],rank=index?5:10;
  const scope=name=>{
   const session=member[name+'_session'],state=member[name+'_state'];
   if(!['user-enabled','user-disabled'].includes(session)||!['user-up','user-down'].includes(state))return null;
   return {off:session==='user-disabled'||state==='user-down',label:session+' · '+state};
  };
  const node=scope('node'),pool=scope('member');
  if(!node||!pool)return null;
  const disabled=node.off?(pool.off?'BOTH':'NODE'):pool.off?'MEMBER':null;
  if(member.member!=='/Common/qa_backend_'+key+':8443'||m.member!==member.member||
     m.priority_group!==rank||m.admin_disabled!==!!disabled||member.disabled_by!==disabled||
     member.candidate!==!disabled)return null;
  entries.push({name:key.toUpperCase(),rank,node:node.label,pool:pool.label,disabled});
 }
 const first=entries.findIndex(m=>!m.disabled),active=entries[first],count=active?1:0;
 if(p.active_count!==count||p.active_members?.length!==count||p.active_groups?.length!==count||
    p.threshold_met!==!!active||path.outcome!==(active?'POOL':'NO_CANDIDATES')||
    active&&(p.active_members[0]!==path.members[first].member||p.active_groups[0]!==active.rank)||
    path.members.some((m,i)=>m.priority_active!==(i===first)))return null;
 return {entries,active};
}
function display(id,phases,undo,restored){
 const panel=el('section'),cards=el('ul');
 panel.id='vAvailabilityReview';panel.className='siteDiagram';
 panel.append(el('strong','New connections · modeled service impact'));
 const active=phases[1].active;
 const note=el('p',active?'Member '+active.name+' has the highest eligible priority if healthy. Verify its health before changing service availability.':
  'No candidates for new connections. Keep an eligible member and check its health before disabling the other.');
 if(!active)note.className='unavailable';
 panel.append(note);
 for(const [i,phase] of phases.entries()){
  const card=el('li');
  card.append(el('strong',['Before','Proposed',undo?'After supplied undo':'After generated undo'][i]));
  if(!phase)card.append(el('p','No modeled rollback path available.'));
  else{
   card.append(el('b',phase.active?'Eligible if healthy · '+phase.active.name+' at priority '+phase.active.rank:'None eligible'));
   for(const entry of phase.entries){
    const status=({NODE:'Excluded by node',MEMBER:'Excluded by member',BOTH:'Excluded by both'})[entry.disabled]||
     (entry===phase.active?'Eligible if healthy':'Standby');
    const settings=el('p');
    settings.append(el('strong',entry.name+' · '+status),el('br'),el('span','Node · '+entry.node),
     el('br'),el('span','Member · '+entry.pool));
    card.append(settings);
   }
  }
  cards.append(card);
 }
 panel.append(cards,el('p','These administrative settings do not establish member health, existing session behavior, connection draining or traffic delivery.'));
 if(id.endsWith('-wrong')&&!restored){
  const warning=el('p','The undo re-enables sessions but leaves state user-down. Restore state user-up too and check the original configuration.');
  warning.className='siteWarning';panel.append(warning);
 }
 return panel;
}
export async function availabilityReview(tx,id,base,proposal,undo,inspectFlow){
 const draft=availabilityDraft(id,'edit'),request=draft.request;
 if(base!==draft.base||proposal!==draft.proposal||undo!==draft.undo)return null;
 const script=undo||tx?.generated_rollback?.script,source=undo?'supplied':'generated';
 const hashes=await Promise.all([digest(base),digest(proposal),script?digest(script):null]);
 if(!script||!bound(tx,hashes,source))return null;
 // Recheck the exact inverse, including generated scripts, as a supplied undo.
 // A flow warning can withhold a generated script in the diagnostic pass.
 // Only the original strict transaction can authorize a modeled inverse.
 const trace=await inspectFlow(JSON.stringify(request),script),f=trace?.flow,q=f?.request;
 if(!bound(trace,hashes,'supplied')||trace.forward_status!==tx.forward_status||
    trace.rollback_gate.verified!==tx.rollback_gate.verified||
    !q||q.source!==request.source||q.destination!==request.destination||q.protocol!==request.protocol||
    q.port!==request.port||q.vlan!==request.vlan||q.path!==request.uri||q.route_domain!==0||
    q.query_supplied!==false||q.hostname!==''||q.sni!==undefined||q.source_port!==undefined||
    q.down!==undefined||f.observations!==undefined)return null;
 const before=configuration(f.before),after=configuration(f.after),back=configuration(f.rollback?.trace);
 if(!before||!after||before.active?.name!=='A'||before.entries.some(row=>row.disabled)||
    (f.rollback?.trace&&!back)||(!back&&tx.rollback_gate.verified))return null;
 const restored=!!back&&JSON.stringify(before.entries)===JSON.stringify(back.entries);
 if(restored&&f.rollback.matches_modeled_path!==true||!restored&&tx.rollback_gate.verified||
    restored!==trace.manual_rollback?.matches_baseline)return null;
 const verified=!!undo&&restored&&suppliedUndo(tx,id);
 const empty=!after.active;
 return {verified,empty,hold:empty||!!undo&&!verified,panel:display(id,[before,after,back],undo,restored)};
}

// File declarations are a separate corpus from TMSH commands. Treat omitted
// settings as absent instead of turning a runtime status into a proposed edit.
const profiles=['asm,ltm','apm,ltm'];
const adminLabels={base:'No explicit settings',both:'Enable A at both levels',parent:'Offline node, enabled member',
 child:'Offline member, enabled node','all-down':'Force both offline',mixed:'Disable A at the node and B at the member'};
const flags={enabled:'Explicitly enabled',disabled:'Disable sessions',down:'User down',offline:'Force offline',
 monitored:'Monitor enabled',excluded:'Monitor disabled',up:'Reported up',unhealthy:'Reported down',
 'invalid-session':'Session disabled spelling','invalid-state':'State disabled spelling'};
const declarations=new Map(adminFlagsExamples().map(({id,text})=>{
 const family=id.split('-')[0],key=id.slice(family.length+1),scope=key.split('-')[0];
 const label=adminLabels[key]??((scope==='node'?'Node A':'Member A')+' · '+flags[key.slice(scope.length+1)]);
 return [id,{id,text,label,family,key}];
}));
const byText=new Map([...declarations.values()].map(row=>[row.text,row]));
export function adminPair(text,capacity=false){
 const original=byText.get(text);
 if(!original)return null;
 const {family,key}=original;
 const both=key==='all-down'||key==='mixed';
 if(capacity!==both||!both&&!key.endsWith('-invalid-session'))return null;
 const scope=key.split('-')[0];
 const target=key==='all-down'?'node-offline':key==='mixed'?'node-disabled':scope+'-disabled';
 const advice=both?'Keep the restriction on node A and remove the explicit member settings. B may receive new connections. Confirm health and capacity first.':
  'Compare the same '+scope+' with session user-disabled. Check that excluding A is intended.';
 const candidate=declarations.get(family+'-'+target);
 return candidate&&candidate!==original?[advice,candidate.text]:null;
}
export function adminForInputs(base,text,profile){
 const row=byText.get(text);
 if(!row||!profiles.includes(profile)||base!==modeledBaseline(profile))return null;
 const {source,destination,port,protocol,uri}=availabilityEdit(row.family+'-member-disable').request;
 return Object.freeze({...row,base,profile,request:Object.freeze({source,destination,port,protocol,uri})});
}
function adminNote(key){
 if(['all-down','mixed'].includes(key))return 'Both targets are excluded. Review capacity before changing service.';
 if(key.endsWith('-invalid-state'))return 'The effect of state disabled is unresolved. Do not assume it behaves like state user-down.';
 if(key.endsWith('-invalid-session'))return 'Compare session disabled with the explicit administrative value session user-disabled.';
 if(/-(monitored|excluded|up|unhealthy)$/.test(key))return 'Reported monitor values cannot establish current health. Review administrative intent.';
 if(key==='parent')return 'A remains excluded by its node setting even though the member is enabled.';
 if(key==='child')return 'A remains excluded by its member setting even though the node is enabled.';
 return 'Check both the node and the member. Omitted settings stay omitted.';
}
export function adminReview(row){
 const panel=el('section');
 panel.append(el('strong',row.label),el('p',adminNote(row.key)),el('p','A request trace can compare priorities assuming available members are healthy. No sessions, draining or traffic were tested.'));
 return panel;
}
export function mountAdminBuilder(root,{pending,apply}){
 const settings=el('div');settings.className='stackSettings';
 function field(id,title){
  const label=el('label',title),control=el('select');
  control.id='vAdmin'+id;label.append(control);settings.append(label);
  return control;
 }
 const profile=field('Profile','Modeled profile'),family=field('Family','HTTP service'),choice=field('Case','File example');
 for(const key of profiles)profile.add(new Option(key.toUpperCase().replace(',',' + '),key));
 family.add(new Option('IPv4','four'));family.add(new Option('IPv6','six'));
 const note=el('p'),preview=el('details'),source=el('pre'),generate=el('button','Verify file offline'),error=el('p');
 preview.append(el('summary','Preview nodes, pool and listener'),source);
 note.setAttribute('role','status');error.setAttribute('role','alert');
 generate.type='button';generate.id='vAdminRun';
 root.replaceChildren(el('p','Compare a full configuration merge with priority A at 10 and B at 5. Omitted values stay omitted. TMSH command results do not apply.'),
  settings,note,preview,generate,error);
 function render(){
  const row=declarations.get(choice.value);
  const draft=adminForInputs(modeledBaseline(profile.value),row.text,profile.value);
  source.textContent=row.text;error.textContent='';
  note.textContent=adminNote(row.key)+' After verification, trace a request to '+draft.request.destination+' on port 80.';
  return draft;
 }
 function populate(key){
  choice.replaceChildren(...[...declarations.values()].filter(r=>r.family===family.value).map(r=>new Option(r.label,r.id)));
  choice.value=family.value+'-'+key;render();
 }
 profile.onchange=choice.onchange=()=>{pending();render()};
 family.onchange=()=>{pending();populate(declarations.get(choice.value).key)};
 generate.onclick=async()=>{
  if(generate.disabled)return;
  const draft=render();
  generate.disabled=true;
  try{await apply(draft.profile,draft.base,draft.text)}
  catch{error.textContent='Unable to verify the file. Reload the example and try again.'}
  finally{generate.disabled=false}
 };
 populate('parent');
}
