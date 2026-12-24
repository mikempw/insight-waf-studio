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
const profiles={'asm,ltm':'ASM + LTM','apm,ltm':'APM + LTM'};
const byPair=new Map();
for(const [key,regular,control] of pairs){
 const [first,second]=key.split('+');
 const extra=control.length===3;
 const altered=control.find((id,i)=>id!==regular[i]);
 const render=ids=>ids.map(i=>templates[i]).join('');
 const entry={key,pairs:render(regular),controls:render(control),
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
 const proposal=original.replaceAll('/Common/rc91_','/Common/'+prefix+'_');
 return Object.freeze({key:row.key,variant,profile,baseline:modeledBaseline(profile),proposal,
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
 root.append(name,note,error,preview,run);
 let busy=false;
 function render(){
  for(const option of second.options)option.disabled=option.value===first.value;
  if(first.value===second.value)second.value=Array.from(second.options).find(o=>!o.disabled).value;
  const options={first:first.value,second:second.value,variant:variant.value,profile:profile.value};
  const draft=buildPair(options);
  name.hidden=!draft.renamable;
  const changed=draft.renamable&&prefix.value!=='rc91';
  note.textContent=[draft.note,changed?'Renamed objects require a fresh check.':'',
   'The modeled baseline contains '+profiles[profile.value]+'. Other modules may require separate provisioning.'].filter(Boolean).join(' ');
  try{
   const current=changed?buildPair({...options,prefix:prefix.value}):draft;
   error.textContent='';
   prefix.removeAttribute('aria-invalid');
   source.textContent=current.proposal;
   run.disabled=busy;
   return current;
  }catch(e){
   error.textContent=e.message;
   prefix.setAttribute('aria-invalid','true');
   source.textContent='';
   run.disabled=true;
   return null;
  }
 }
 const edit=()=>{pending();render()};
 for(const input of [first,second,variant,profile])input.onchange=edit;
 prefix.oninput=edit;
 run.onclick=async()=>{
  if(busy)return;
  const draft=render();
  if(!draft)return;
  busy=true;run.disabled=true;
  try{await apply(draft.profile,draft.baseline,draft.proposal)}
  catch{error.textContent='Unable to open this draft. Check your current inputs and try again.'}
  finally{busy=false;run.disabled=false}
 };
 render();
}
