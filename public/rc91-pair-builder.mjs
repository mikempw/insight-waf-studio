// Compose two synthetic declarations. Only Studio's existing offline merge
// verifier consumes the result. The templates carry no device outcomes.
import {modeledBaseline} from './merge-generator.mjs';
import {pairs,templates} from './rc91-pair-templates.mjs';

const labels={
 ltm:'LTM',asm:'ASM / WAF',apm:'APM',afm:'AFM',gtm:'DNS / GTM',sslo:'SSLO',
 cgnat:'CGNAT',pem:'PEM',avr:'AVR',irules:'iRules',tls:'Client TLS',net:'Network',
 sys:'System',cm:'Device groups',auth:'Partitions',dos:'DoS',fps:'Fraud Protection','url-db':'URL database'
};
const controls={
 1052:'The LDAP example specifies only an address. Check the required connection settings.',
 1061:'The Wide IP points to a missing DNS pool.',
 1085:'The virtual server points to a missing pool.',
 1087:'The VLAN uses tag 4095. Check the allowed tag range.',
 1089:'The client TLS profile references a missing parent.',
 1091:'The virtual server references a missing iRule.',
 1094:'The device group references a missing device.',
 1100:'Analytics selects off-box TCP without a destination.',
 1104:'The firewall rule references a missing source address list.',
 1109:'The translation pool adds an empty block after the address range.',
 1120:'The URL category omits the display name.'
};
// Some reference examples replace the kind of object or remove a constraint.
// Name those tradeoffs before offering the standard draft to the verifier.
const remedies={
 1052:['example','Check the LDAP server and bind settings separately. The standard pair uses a URL filter and omits LDAP.'],
 1061:['example','Declare the referenced A pool to keep this Wide IP. The standard pair uses a datacenter without a Wide IP.'],
 1085:['repair','Declare /Common/rc91_pool and point the virtual server at it. The example pool still needs backend members.'],
 1087:['repair','Change VLAN tag 4095 to the example tag 301. Check for conflicts before choosing a tag for your network.'],
 1089:['repair','Set the parent of /Common/rc91_ssl to /Common/clientssl. Check the inherited TLS settings.'],
 1091:['example','To keep this virtual server, declare and attach its iRule. The standard pair uses a standalone iRule without that listener.'],
 1094:['example','Select an existing peer before adding it to the group. The example removes the missing device, leaving an empty group.'],
 1100:['example','Configure the off-box destination separately. The standard pair uses an analytics profile and omits the global export setting.'],
 1104:['example','Declare the source address list to retain the restriction. The standard example removes that filter and allows TCP from more sources.'],
 1109:['repair','Remove the empty block after 192.0.2.0/28. Keep the address range as a plain member.'],
 1120:['repair','Set the URL category display name to qa.']
};
const profiles={'asm,ltm':'ASM + LTM','apm,ltm':'APM + LTM'};
// The fixed three-family examples use the same individual declarations.
export const familyLabels=Object.freeze(labels);
export const profileLabels=Object.freeze(profiles);
export function familyVariation(id){
 if(!Object.hasOwn(remedies,id))throw Error('Unknown test variation.');
 const [kind,guidance]=remedies[id];
 return {kind,guidance,note:controls[id]};
}
const byPair=new Map();
for(const [key,regular,control] of pairs){
 const [first,second]=key.split('+');
 const extra=control.length===3;
 const at=control.findIndex((id,i)=>id!==regular[i]);
 const altered=control[at];
 const [kind,guidance]=extra?['remove','Remove the extra TLS example. The two selected declarations stay unchanged.']:remedies[altered];
 const render=ids=>ids.map(i=>templates[i]).join('');
 const entry={key,pairs:render(regular),controls:render(control),kind,guidance,
  before:templates[altered],after:extra?'':templates[regular[at]],
  note:extra?'A third declaration adds a TLS profile with a missing parent.':controls[altered]};
 byPair.set(key,entry);
 byPair.set(second+'+'+first,entry);
}

export function buildPair({first,second,variant='pairs',prefix='rc91',profile='asm,ltm'}){
 if(![first,second].every(k=>typeof k==='string'&&Object.hasOwn(labels,k))||first===second)
  throw Error('Choose two different configuration families.');
 if(typeof profile!=='string'||!Object.hasOwn(profiles,profile))throw Error('Choose a modeled lab profile.');
 if(!['pairs','controls'].includes(variant))throw Error('Choose a pair or a test variation.');
 const row=byPair.get(first+'+'+second);
 const original=row[variant],renamable=original.includes('/Common/rc91_');
 if(typeof prefix!=='string'||!/^[A-Za-z][A-Za-z0-9_-]{0,39}$/.test(prefix))
  throw Error('Use 1–40 letters, digits, underscores or hyphens. Start with a letter.');
 const rename=text=>text.replaceAll('/Common/rc91_','/Common/'+prefix+'_');
 const proposal=rename(original);
 const correction=variant==='controls'?Object.freeze({
  kind:row.kind,guidance:rename(row.guidance),before:rename(row.before),after:rename(row.after),
  proposal:rename(row.pairs)
 }):null;
 return Object.freeze({key:row.key,variant,profile,baseline:modeledBaseline(profile),proposal,correction,
  renamable,customized:original!==proposal,note:variant==='controls'?row.note:'',
  deploymentEnabled:false,rollbackVerified:false,nativeVerified:false});
}

function element(tag,text){
 const node=document.createElement(tag);
 if(text)node.textContent=text;
 return node;
}

export function mountPairBuilder(root,{apply,pending}){
 root.replaceChildren(element('p','Combine two independent examples in one offline merge. This checks configuration syntax and dependencies. It does not connect the services or test traffic.'));
 function menu(title,id,options,initial){
  const label=element('label',title),input=element('select');
  input.id=id;
  for(const [value,name] of Object.entries(options))input.add(new Option(name,value));
  input.value=initial;
  label.append(input);
  root.append(label);
  return input;
 }
 const first=menu('First family','vPairFirst',labels,'ltm');
 const second=menu('Second family','vPairSecond',labels,'asm');
 const variant=menu('Example','vPairVariant',{pairs:'Standard declarations',controls:'Test a dependency or property'},'pairs');
 const profile=menu('Modeled baseline','vPairProfile',profiles,'asm,ltm');
 const name=element('label','Prefix for /Common objects'),prefix=element('input');
 prefix.id='vPairPrefix';prefix.value='rc91';prefix.maxLength=40;prefix.spellcheck=false;
 name.append(prefix);
 const note=element('p'),error=element('p'),preview=element('details'),source=element('pre');
 preview.append(element('summary','Preview declarations'),source);
 note.setAttribute('role','status');
 error.setAttribute('role','alert');
 error.className='bad';
 const run=element('button','Generate and verify offline');
 run.id='vPairGenerate';run.type='button';
 const panel=element('div'),remedy=element('p'),diff=element('details'),fix=element('button');
 panel.id='vPairCorrection';remedy.id='vPairRemedy';remedy.setAttribute('role','status');
 const before=element('pre'),after=element('pre'),heading=element('strong');
 before.id='vPairBefore';after.id='vPairAfter';
 diff.append(element('summary','Compare affected declarations'),element('strong','Test variation'),before,heading,after);
 fix.id='vPairFix';fix.type='button';fix.setAttribute('aria-describedby',remedy.id);
 panel.append(remedy,diff,fix);
 root.append(name,note,error,preview,run,panel);
 let busy=false,revision=0;
 function showCorrection(correction){
  panel.hidden=!correction;
  remedy.textContent=correction?.guidance??'';
  before.textContent=correction?.before??'';
  after.textContent=correction?.after??'';
  heading.textContent=correction?.after?'Standard declaration':'Removed from the pair';
  fix.textContent=correction?.kind==='repair'?'Correct and verify offline':
   correction?.kind==='remove'?'Remove extra TLS example and verify':'Verify standard example instead';
  fix.disabled=busy||!correction;
 }
 function render(){
  for(const option of second.options)option.disabled=option.value===first.value;
  if(first.value===second.value)second.value=Array.from(second.options).find(o=>!o.disabled).value;
  const options={first:first.value,second:second.value,variant:variant.value,profile:profile.value};
  const draft=buildPair(options);
  // An Analytics control may have only singleton settings but its
  // corresponding standard profile still uses the operator's prefix.
  const canRename=draft.renamable||!!draft.correction?.proposal.includes('/Common/rc91_');
  name.hidden=!canRename;
  const changed=canRename&&prefix.value!=='rc91';
  note.textContent=[draft.note,changed?'Renamed objects require a fresh check.':'',
   'The modeled baseline contains '+profiles[profile.value]+'. Other modules may require separate provisioning.'].filter(Boolean).join(' ');
  try{
   const current=changed?buildPair({...options,prefix:prefix.value}):draft;
   error.textContent='';
   prefix.removeAttribute('aria-invalid');
   source.textContent=current.proposal;
   showCorrection(current.correction);
   run.disabled=busy;
   return current;
  }catch(e){
   error.textContent=e.message;
   prefix.setAttribute('aria-invalid','true');
   source.textContent='';
   showCorrection(null);
   run.disabled=true;
   return null;
  }
 }
 const edit=()=>{revision++;pending();render()};
 for(const input of [first,second,variant,profile])input.onchange=edit;
 prefix.oninput=edit;
 async function check(correct){
  if(busy)return;
  const draft=render(),token=revision;
  if(!draft||(correct&&!draft.correction))return;
  busy=run.disabled=fix.disabled=true;
  try{
   // The editor owns confirmation for replacing an existing proposal. A
   // declined prompt must leave the selected variation and preview intact.
   const proposal=correct?draft.correction.proposal:draft.proposal;
   const replaced=await apply(draft.profile,draft.baseline,proposal);
   if(correct&&replaced===true&&token===revision){
    variant.value='pairs';
    diff.open=false;
    render();
   }
  }catch{
   if(token===revision)error.textContent='Unable to open this draft. Check your current inputs and try again.';
  }finally{
   busy=false;
   run.disabled=prefix.getAttribute('aria-invalid')==='true';
   fix.disabled=run.disabled||panel.hidden;
  }
 }
 run.onclick=()=>check(false);
 fix.onclick=()=>check(true);
 render();
}
