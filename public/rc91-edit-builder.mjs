// Setup and edit previews are fixed strings. Verification alone looks up
// recorded whole transactions and binds any local inverse to the editor.
import {backlogVectors} from './rc91-backlog-vectors.mjs';
import {thresholdVectors} from './rc91-threshold-vectors.mjs';
import {quorumVectors} from './rc91-quorum-vectors.mjs';
import {editVectors} from './rc91-edit-vectors.mjs';
import {restoreVectors} from './rc91-restore-vectors.mjs';
import {serviceBaseline} from './rc91-edit-baseline.mjs';
import {dnatVectors} from './rc91-dnat-vectors.mjs';

const groups={
 priority:['Member priority','Member B priority group · 5 → 15','10 instead of 5'],
 ratio:['Member ratio','Member B ratio · 1 → 3','2 instead of 1'],
 monitor:['Pool monitor','Health monitor · HTTP → TCP','HTTPS instead of HTTP'],
 limit:['Node limit','Node A connection limit · 100 → 200','150 instead of 100'],
 add:['Add a member','Member B · keep port 8080 and add 8081','deletes the original port instead of the added one'],
 remove:['Remove a member','Member B · remove port 8080','adds port 8081 instead of 8080'],
 replace:['Replace members','Keep member A and move member B from port 8080 to 8081','leaves out member B'],
 protocol:['Transport','TCP and HTTP profiles → UDP transport and profile','changes back to TCP while retaining a UDP profile'],
 profile:['Profiles','TCP and HTTP profiles → TCP only','restores HTTP on the server side only'],
 snat:['Source translation','Automap → no translation','requests SNAT without restoring Automap'],
 switch:['Switch pools','Default pool · qa_origin → new qa_alternate','tries to delete the alternate pool while it is still referenced'],
 multi:['Both members','A ratio · 2 → 4. B priority · 5 → 15 and ratio · 1 → 3','leaves member A at ratio 4'],
 session:['Member sessions','Member B sessions · enabled → disabled'],
 state:['Member state','Member B state · user-up → user-down'],
 'connection-limit':['Member limit','Member B connection limit · 35 → 80'],
 service:['Service setup','Create two nodes, a pool and an HTTP virtual server']
};
const variants={forward:'Forward change',reverse:'Change and undo',wrong:'Incorrect undo',cleanup:'Remove the service',
 generated:'Generated undo'};
const controls={
 'priority-missing-member':['Absent member','Change priority on port 8081. Member B uses port 8080.'],
 'ratio-zero':['Zero ratio','Member B ratio · 1 → 0'],
 'monitor-missing':['Absent monitor','Pool monitor · HTTP → qa_absent'],
 'add-duplicate':['Duplicate member','Add member B again on port 8080.'],
 'protocol-only':['UDP transport only','Switch to UDP while keeping TCP and HTTP profiles.'],
 'profile-only':['UDP profile only','Use a UDP profile while keeping TCP transport.'],
 'snat-missing':['Absent SNAT pool','Automap → missing SNAT pool qa_absent'],
 'switch-missing':['Absent pool','Default pool · qa_origin → missing pool qa_absent'],
 'service-forward':['Setup only','Create two nodes, a pool and an HTTP virtual server.'],
 'service-cleanup':['Setup and cleanup','Remove the virtual server, pool and both nodes.']
};
const rows=[...editVectors(),...restoreVectors()];
const cases=new Map(rows.map(({id,commands})=>{
 const group=id.startsWith('connection-limit-')?'connection-limit':id.split('-')[0];
 const variant=id.slice(group.length+1),[title,change,wrong]=groups[group];
 const setup=commands.slice(0,4).join('\n'),baseline=serviceBaseline(commands);
 const edits=commands.slice(4).join('\n');
 const restored=id.endsWith('-restored');
 const [label,diff]=restored?['Issue and correction',controls[id.slice(0,-9)][1]]:controls[id]??[variants[variant],change];
 if(!title||!label||(!edits&&id!=='service-forward'))
  throw Error('Unexpected service edit.');
 const note=variant==='wrong'?'Deliberately incorrect undo · '+wrong+'. A valid transaction can still leave the service changed.':
  restored?'The next command attempts a correction in the same transaction. Check the original change separately. This is not an independent rollback test.':
  ['reverse','generated'].includes(variant)?'The proposed undo targets the starting service. A combined transaction cannot verify a separate rollback.':
  variant==='cleanup'?'Cleanup targets an empty inventory. It removes the service instead of restoring its original values.':
  'Check the generated inverse against the actual configuration before making changes.';
 const split=group==='switch'?6:5;
 const undo=['reverse','wrong','generated'].includes(variant)?commands.slice(split).join('\n')+'\n':'';
 const forward=undo?commands.slice(4,split).join('\n'):edits;
 return [id,{group,label,diff,edits,note,batch:commands.join('\n'),forward,undo,setup,baseline}];
}));


// Keep the original HTTP monitor in the synthetic baseline. A second
// command is an inverse only when the example explicitly designates it.
groups.quorum=['Monitor combinations'];
const monitorLabels={
 both:'Require HTTP and TCP',opposite:'Require TCP and HTTP',any:'One of two',every:'Two of two',
 majority:'Two of three',conjunction:'List with and',bare:'Omit of',one:'One listed check',
 single:'HTTP only',short:'Short names',none:'Disable checks',default:'Use default',
 repeated:'Repeated check',mixed:'Qualified and short names',duplicate:'Duplicate checks in a list',
 missing:'Missing monitor','missing-list':'Missing monitor in a list',zero:'Minimum of zero',
 excess:'Three of two','strict-to-loose':'All checks to one check','loose-to-strict':'One check to all checks'
};
const reversals={all:'HTTP and TCP',minimum:'One of two',two:'Two with and',optional:'Missing list entry'};
for(const {id,commands} of quorumVectors()){
 const [key,kind]=id.split('-');
 const inverse=Object.hasOwn(reversals,key),correct=kind==='restore';
 const setup=commands.slice(0,4).join('\n'),edits=commands.slice(4).join('\n');
 const label=inverse?reversals[key]+(correct?' · restore HTTP':' · incorrect undo'):monitorLabels[id];
 if(!label||commands.length<5)throw Error('Unexpected pool monitor edit');
 const forward=inverse?commands[4]:edits,undo=inverse?commands[5]+'\n':'';
 const diff='Starting monitor · HTTP. '+label+'.';
 const note=inverse?(correct?'The last command restores the original monitor name. Verify the edit separately before relying on its undo.':
  'Deliberately incorrect undo · the last command leaves TCP instead of HTTP. Check Edits only to see the residual change.'):
  'Check the required successes and the service on the member port. A TCP connection alone cannot prove a valid HTTP response.';
 cases.set('quorum-'+id,{group:'quorum',label,diff,edits,note,batch:commands.join('\n'),forward,undo,setup,
  baseline:serviceBaseline(commands)});
}

groups.threshold=['Restore a monitor rule'];
const originalRules={one:'One of two',both:'Two of two',all:'HTTP and TCP'};
const stages={setup:'Setup only',edit:'Change to TCP',inverse:'Restore original',
 partial:'Incorrect undo',conjunction:'Malformed undo',prefix:'Invalid first edit'};
for(const {id,commands} of thresholdVectors()){
 const [key,stage]=id.split('-');
 const family=originalRules[key]??(key==='two'?'List containing and':'Missing list entry');
 const label=family+' · '+stages[stage];
 const setup=commands.slice(0,4).join('\n'),edits=commands.slice(4).join('\n');
 const diff='Monitor rule · '+label+'.';
 const note=stage==='partial'?'Deliberately incorrect undo · HTTP alone cannot restore the previous rule.':
  stage==='conjunction'?'Invalid undo · separate names with spaces inside a minimum list.':
  stage==='prefix'?'Check the first edit on its own. A later replacement might hide the missing reference.':
  'Compare the starting monitor rule with the last command. A matching transaction result does not prove rollback.';
 cases.set('threshold-'+id,{group:'threshold',label,diff,edits,note,batch:commands.join('\n'),
  forward:commands[4]??'',undo:commands[5]?commands[5]+'\n':'',setup,baseline:serviceBaseline(commands)});
}

groups.backlog=['Queue limits and service recovery'];
for(const {id,commands} of backlogVectors()){
 const [name,stage]=id.split('-');
 const fields={depth:'Queue depth',toggle:'Queue on limit',time:'Queue time',retry:'Reselection attempts',
  down:'Pool action',ramp:'Slow ramp',queue:'Three queue settings',policy:'Recovery settings',all:'All six settings'};
 const stages={edit:'Change',inverse:'Restore original',partial:'Incorrect undo'};
 const setup=commands.slice(0,4).join('\n'),edits=commands.slice(4).join('\n');
 const patch=commands[4]?.split(' ').slice(4).join(' ');
 const label=!patch?'Starting pool':stages[stage]?fields[name]+' · '+stages[stage]:patch;
 const diff=patch?'Proposed settings · '+patch:'Two members with a connection limit of 20 each.';
 const omitted={queue:'queue-time-limit',policy:'slow-ramp-time',all:'slow-ramp-time'};
 const note=stage==='partial'?'Deliberately incorrect undo · '+omitted[name]+' stays changed.':
  stage==='inverse'?'Use Edits only to check the supplied undo against the original settings. A whole batch can pass without restoring them.':
  'Check each value against the initial service. A configured limit does not predict actual queue occupancy or recovery time.';
 cases.set('backlog-'+id,{group:'backlog',label,diff,edits,note,batch:commands.join('\n'),
  forward:commands[4]??'',undo:commands[5]?commands[5]+'\n':'',setup,baseline:serviceBaseline(commands)});
}

// Only the reverse and wrong controls supply an independent undo. A second
// edit can also be a second forward step or an attempted in-batch correction.
const translations={
 address:['Keep the listener address','The port still changes to 8080. Check that the backend handles the listener address.'],
 port:['Keep the listener port','The address changes to the member IP. Check the service on the original port.'],
 both:['Keep address and port','Both candidates retain the same listener destination. Verify backend bindings and return routing.'],
 enable:['Translate both fields','Start with translation off and switch to each member address and port.'],
 implicit:['Both settings omitted','Explicitly enabling an omitted setting can reproduce the destination without restoring the original configuration.'],
 partial:['Port setting omitted','The starting service specifies address translation only. Check whether rollback restores that distinction.'],
 separate:['Disable in two steps','Disable port translation first and address translation second. Both edits are forward steps.'],
 'invalid-address':['Invalid address setting','Use enabled or disabled for address translation.'],
 'invalid-port':['Invalid port setting','Use enabled or disabled for port translation.'],
 'repair-address':['Correct an invalid address setting','A later command cannot repair a syntax error that stopped staging.'],
 'repair-port':['Correct an invalid port setting','Check the first command before relying on the final value.'],
 'repeated-address':['Repeat the address setting','Choose one address setting per command.'],
 'repeated-port':['Repeat the port setting','Choose one port setting per command.'],
 'missing-pool':['Missing pool','Check the pool reference separately from the translation settings.'],
 'restored-pool':['Restore only the pool','Both translation settings remain disabled. Restoring the pool reference alone is not a complete undo.']
};
for(const {id,commands} of dnatVectors()){
 const [,family,key,action]=/^(https?)-(.+?)(?:-(forward|reverse|wrong))?$/.exec(id);
 const [title,guidance]=translations[key],port=family==='https'?443:80;
 const group='dnat-'+family,cut=action==='reverse'||action==='wrong'?5:commands.length;
 groups[group]=['Destination translation · '+family.toUpperCase()];
 const label=title+(action?' · '+variants[action]:'');
 const diff='Listener 198.51.100.101:'+port+' → pool members 192.0.2.81 and 192.0.2.82 on port 8080. '+guidance;
 const note=action==='wrong'?'Deliberately incorrect undo. Compare the remaining settings with the initial virtual server.':
  action==='reverse'?'A valid combined batch can still leave a different configuration. Use Edits only to test the supplied undo.':
  'Use Edits only to inspect the modeled destinations when the forward change passes. No connection or TLS handshake is tested.';
 cases.set('dnat-'+id,{group,label,diff,note,port,setup:commands.slice(0,4).join('\n'),baseline:serviceBaseline(commands),
  batch:commands.join('\n'),edits:commands.slice(4).join('\n'),forward:commands.slice(4,cut).join('\n'),
  undo:cut<commands.length?commands[cut]+'\n':''});
}

// Only the explicit supplied-undo check can verify these examples. Neither
// accepting the combined batch nor generating another inverse is sufficient.
export async function boundEditUndo(tx,baseline,forward,undo){
 const report=tx?.change_report,manual=tx?.manual_rollback;
 if(!undo||![...cases.values()].some(row=>row.undo===undo&&row.baseline===baseline)||
    tx?.mode!=='transaction'||tx.strict!==true||tx.applied!==false||
    tx.native_verified!==false||tx.cancelled!==false||tx.target_version!=='17.5.1.6'||
    tx.rollback_gate?.source!=='supplied'||report?.rollback?.gate?.source!=='supplied')return false;
 for(const [key,value] of Object.entries({baseline,proposal:forward,rollback:undo})){
  const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value));
  const digest=Array.from(new Uint8Array(bytes),v=>v.toString(16).padStart(2,'0')).join('');
  if(report.sha256?.[key]!==digest)return false;
 }
 const gate=g=>g.required===true&&g.verified===true&&g.status==='VERIFIED';
 return gate(tx.rollback_gate)&&gate(report.rollback.gate)&&tx.status==='PASS'&&tx.forward_status==='PASS'&&
  tx.finding_count===0&&tx.findings?.length===0&&report.status==='PASS'&&report.coverage_gaps===0&&
  report.rollback.manual==='PASS'&&report.rollback.residual_count===0&&manual?.status==='PASS'&&
  manual.matches_baseline===true&&manual.residual_objects?.length===0&&manual.coverage?.gap_count===0&&
  manual.steps?.length===undo.trimEnd().split('\n').length&&manual.steps.every(step=>step.status==='STAGED');
}

export function mountEditBuilder(root,{pending,apply}){
 const el=(tag,text='')=>Object.assign(document.createElement(tag),{textContent:text});
 const settings=el('div');
 settings.className='stackSettings';
 function field(key,title){
  const label=el('label',title),select=el('select');
  select.id='vEdit'+key;
  label.append(select);
  settings.append(label);
  return select;
 }
 const group=field('Group','Service setting'),choice=field('Case','Change'),mode=field('Mode','Check');
 for(const [id,[title]] of Object.entries(groups))group.add(new Option(title,id));
 mode.add(new Option('Setup and edits','batch'));
 mode.add(new Option('Edits only','edit'));
 const guide=el('div'),setupTitle=el('strong'),before=el('pre'),after=el('pre');
 guide.id='vEditGuide';
 guide.setAttribute('role','status');
 before.id='vEditSetup';
 after.id='vEditDelta';
 const inverse=el('div'),rollback=el('pre');
 rollback.id='vEditUndo';
 inverse.append(el('strong','Supplied rollback · checked separately'),rollback);
 const button=el('button'),error=el('p');
 button.id='vEditGenerate';
 button.type='button';
 error.setAttribute('role','alert');
 root.replaceChildren(el('p','Compare the whole TMSH transaction with the same edits on a populated service. The preview stays separate from the editor until you verify it.'),
  settings,guide,setupTitle,before,el('strong','Proposed edits'),after,inverse,button,error);
 function render(){
  const row=cases.get(choice.value),edit=mode.value==='edit';
  setupTitle.textContent=edit?'Starting service · synthetic bigip.conf':'Initial setup · first four commands';
  before.textContent=edit?row.baseline:row.setup;
  after.textContent=(edit?row.forward:row.edits)||'No edits in this example.';
  rollback.textContent=edit?row.undo:'';
  inverse.hidden=!rollback.textContent;
  guide.replaceChildren(el('p',row.diff),el('p',row.note),el('p',edit?
   'Only the edits run against this synthetic configuration. No recorded VE result applies. '+(row.undo?
    'Studio checks whether the supplied rollback restores the starting objects.':'Check Rollback for the modeled inverse.'):
   'Setup and edits run together in an empty lab model. Only the complete batch can match a recorded VE validation. No device is changed.'));
  button.textContent=edit?(row.undo?'Check supplied rollback':'Verify edits offline'):'Verify batch offline';
  button.disabled=edit&&!row.edits;
  error.textContent=button.disabled?'Choose Setup and edits to check these four commands.':'';
  return row;
 }
 function populate(){
  choice.replaceChildren();
  for(const [id,row] of cases)if(row.group===group.value)choice.add(new Option(row.label,id));
  render();
 }
 group.onchange=()=>{pending();populate()};
 choice.onchange=mode.onchange=()=>{pending();render()};
 button.onclick=async()=>{
  if(button.disabled)return;
  const row=render(),edit=mode.value==='edit';
  if(button.disabled)return;
  button.disabled=true;
  try{await apply(edit?row.baseline:'',edit?row.forward:row.batch,row.note,choice.value.endsWith('-wrong')||choice.value.endsWith('-partial'),edit?row.undo:'',edit?row.port:undefined)}
  catch{error.textContent='Unable to check this service edit. Review the commands and retry.'}
  finally{button.disabled=false}
 };
 populate();
}
