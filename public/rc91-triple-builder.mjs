// Fixed, independent declarations. No device or verdict lookup occurs here.
// The verifier owns replacement confirmation and checks the complete draft.
import {modeledBaseline} from './merge-generator.mjs';
import {familyLabels,profileLabels,familyVariation} from './rc91-pair-builder.mjs';
import {pairs,templates} from './rc91-pair-templates.mjs';

// Keep the original 54 examples and controls at their published indices.
const choices=[
 ['asm+pem+net','net'],['asm+cgnat+auth','cgnat'],['asm+sys+cm','cm'],
 ['asm+avr+dos','avr'],['asm+irules+url-db','irules'],['asm+tls+fps','tls'],
 ['ltm+pem+auth','ltm'],['ltm+cgnat+cm','ltm'],['ltm+sys+dos','ltm'],
 ['ltm+avr+url-db','url-db'],['ltm+irules+fps','ltm'],['ltm+tls+net','tls'],
 ['sslo+pem+cm','cm'],['sslo+cgnat+dos','cgnat'],['sslo+sys+url-db','url-db'],
 ['sslo+avr+fps','avr'],['sslo+irules+net','irules'],['sslo+tls+auth','tls'],
 ['apm+pem+dos','apm'],['apm+cgnat+url-db','apm'],['apm+sys+fps','apm'],
 ['apm+avr+net','net'],['apm+irules+auth','irules'],['apm+tls+cm','cm'],
 ['afm+pem+url-db','afm'],['afm+cgnat+fps','afm'],['afm+sys+net','afm'],
 ['afm+avr+auth','avr'],['afm+irules+cm','afm'],['afm+tls+dos','tls'],
 ['gtm+pem+fps','gtm'],['gtm+cgnat+net','gtm'],['gtm+sys+auth','gtm'],
 ['gtm+avr+cm','gtm'],['gtm+irules+dos','irules'],['gtm+tls+url-db','url-db'],
 ['asm+ltm+sslo','ltm'],['asm+ltm+apm','apm'],['sslo+apm+afm','apm'],
 ['sslo+apm+gtm','gtm'],['afm+gtm+asm','afm'],['afm+gtm+ltm','afm'],
 ['pem+cgnat+sys','cgnat'],['pem+cgnat+avr','cgnat'],['sys+avr+irules','avr'],
 ['sys+avr+tls','avr'],['irules+tls+pem','irules'],['irules+tls+cgnat','tls'],
 ['net+auth+cm','net'],['net+auth+dos','net'],['cm+dos+url-db','cm'],
 ['cm+dos+fps','cm'],['url-db+fps+net','url-db'],['url-db+fps+auth','url-db'],
];
const standard=new Map(),control=new Map();
for(const [pair,regular,variation] of pairs){
 pair.split('+').forEach((name,index)=>{
  standard.set(name,regular[index]);
  // An appended TLS control is not an intrinsic fault in either family.
  if(variation.length===2&&variation[index]!==regular[index])control.set(name,variation[index]);
 });
}
// Describe only the objects shown in the fixed templates. A family label
// alone can otherwise suggest an access policy or HA setup that is absent.
const objects={
 1052:'LDAP server',1059:'DNS datacenter',1061:'DNS Wide IP',1078:'WAF policy',
 1085:'virtual server',1086:'VLAN',1087:'VLAN',1088:'client SSL profile',1089:'client SSL profile',
 1090:'iRule',1091:'virtual server',1093:'device group',1094:'device group',1095:'administrative partition',
 1096:'application service',1100:'global analytics settings',1104:'firewall rule list',1106:'firewall rule list',
 1108:'analytics profile',1109:'translation pool',1110:'translation pool',1113:'PEM policy',
 1114:'anti-fraud profile',1115:'DoS profile',1119:'URL category',1120:'URL category',
 1121:'URL filter',1122:'SSLO provisioning level',1123:'pool and virtual server'
};
const signature=names=>names.toSorted().join('+');
const original=new Set(choices.map(([key])=>signature(key.split('+'))));
const families=[...standard.keys()];
for(let i=0;i<families.length;i++)for(let j=i+1;j<families.length;j++){
 for(let k=j+1;k<families.length;k++){
  const names=[families[i],families[j],families[k]];
  if(original.has(signature(names)))continue;
  // Match the first independent fault in the sweep. The missing-iRule
  // control would collide with the LTM example's virtual server.
  const fault=names.find(name=>control.has(name)&&!(name==='irules'&&names.includes('ltm')));
  choices.push([names.join('+'),fault??'missing-tls']);
 }
}
const examples=choices.map(([key,altered])=>{
 const names=key.split('+'),extra=altered==='missing-tls';
 const id=control.get(extra?'tls':altered);
 const {kind,note,guidance}=extra?{
  kind:'remove',
  note:'An extra TLS profile outside the three selected families references a missing parent.',
  guidance:'Remove only the extra TLS example. The three selected declarations stay unchanged.'
 }:familyVariation(id);
 const template=name=>templates[standard.get(name)];
 const proposal=names.map(template).join('');
 return {key,names,altered,title:names.map(n=>familyLabels[n]).join(' + '),
  standard:proposal,control:extra?proposal+templates[id]:names.map(n=>n===altered?templates[id]:template(n)).join(''),note,
  correction:Object.freeze({kind,guidance:guidance.replace('standard pair','standard example'),
   before:templates[id],after:extra?'':template(altered),proposal})};
});

export function tripleOptions(filters=[]){
 if(!Array.isArray(filters)||filters.length>3||new Set(filters).size!==filters.length||
    [...filters].some(name=>!standard.has(name)))throw Error('Choose up to three different families.');
 return examples.flatMap(({names,title},index)=>filters.every(name=>names.includes(name))?[{index,title}]:[]);
}

export function buildTriple(options={}){
 const settings={index:0,variant:'standard',profile:'asm,ltm'};
 if(!options||typeof options!=='object'||![Object.prototype,null].includes(Object.getPrototypeOf(options)))
  throw Error('Choose a fixed three-family example.');
 for(const key of Reflect.ownKeys(options)){
  const property=Object.getOwnPropertyDescriptor(options,key);
  if(!Object.hasOwn(settings,key)||!property||!Object.hasOwn(property,'value'))
   throw Error('Choose a fixed three-family example.');
  settings[key]=property.value;
 }
 const {index,variant,profile}=settings;
 if(!Number.isInteger(index)||index<0||index>=examples.length)throw Error('Choose a listed example.');
 if(!['standard','control'].includes(variant))throw Error('Choose the standard example or its test variation.');
 if(typeof profile!=='string'||!Object.hasOwn(profileLabels,profile))throw Error('Choose a modeled lab profile.');
 const example=examples[index],changed=variant==='control';
 return Object.freeze({index,key:example.key,variant,profile,baseline:modeledBaseline(profile),
  proposal:example[variant],note:changed?example.note:'',correction:changed?example.correction:null,
  deploymentEnabled:false,nativeVerified:false,rollbackVerified:false});
}

function el(tag,text=''){
 const node=document.createElement(tag);
 node.textContent=text;
 return node;
}

export function mountTripleBuilder(root,{pending,apply}){
 function select(parent,id,title,choices){
  const label=el('label',title),input=el('select');
  input.id='vTriple'+id;
  for(const [value,name] of Object.entries(choices))input.add(new Option(name,value));
  label.append(input);
  parent.append(label);
  return input;
 }
 root.replaceChildren(el('p','Combine three independent examples in one offline merge. This checks configuration syntax and dependencies. It does not connect services or test traffic.'));
 const filterBox=el('fieldset');
 filterBox.className='stackOptions';
 const settings=el('div');
 settings.className='stackSettings';
 const count=el('p'),clear=el('button','Clear filters');
 count.id='vTripleCount';count.setAttribute('role','status');
 clear.id='vTripleClear';clear.type='button';
 filterBox.append(el('legend','Filter by up to three families'),settings,count,clear);
 root.append(filterBox);
 const filters=['Family','Family2','Family3'].map((id,i)=>
  select(settings,id,['First family','Second family','Third family'][i],{all:'Any family',...familyLabels}));
 const choice=select(root,'Case','Three-family example',{});
 function refreshChoices(){
  const selected=choice.value;
  const names=filters.map(input=>input.value).filter(value=>value!=='all');
  for(const input of filters)for(const option of input.options){
   option.disabled=input.value!==option.value&&names.includes(option.value);
  }
  const matches=tripleOptions(names);
  choice.replaceChildren(...matches.map(({index,title})=>new Option(title,String(index))));
  if(matches.some(row=>String(row.index)===selected))choice.value=selected;
  count.textContent=matches.length===1?'1 matching example':matches.length+' matching examples';
  clear.disabled=!names.length;
 }
 refreshChoices();
 const variant=select(root,'Variant','Version',{standard:'Standard declarations',control:'Test a dependency or property'});
 const profile=select(root,'Profile','Modeled baseline',profileLabels);
 const note=el('p'),alert=el('p');
 note.id='vTripleNote';note.setAttribute('role','status');
 alert.id='vTripleError';alert.setAttribute('role','alert');alert.className='bad';
 const preview=el('details'),source=el('pre');
 source.id='vTriplePreview';
 preview.append(el('summary','Preview declarations'),source);
 const run=el('button','Generate and verify offline');
 run.type='button';run.id='vTripleGenerate';
 const panel=el('div'),remedy=el('p'),fix=el('button'),diff=el('details');
 panel.id='vTripleCorrection';remedy.id='vTripleRemedy';remedy.setAttribute('role','status');
 fix.id='vTripleFix';fix.type='button';fix.setAttribute('aria-describedby',remedy.id);
 const before=el('pre'),after=el('pre'),heading=el('strong','Standard example');
 diff.append(el('summary','Compare affected declarations'),el('strong','Test variation'),before,
  heading,after);
 panel.append(remedy,diff,fix);
 root.append(note,preview,alert,run,panel);
 let revision=0,busy=false;
 function render(){
  const draft=buildTriple({index:choice.selectedIndex<0?-1:Number(choice.value),variant:variant.value,profile:profile.value});
  const example=examples[draft.index],correction=draft.correction;
  const selected=example.names.map(name=>draft.correction&&name===example.altered?control.get(name):standard.get(name));
  if(draft.correction&&example.altered==='missing-tls')selected.push(control.get('tls'));
  note.textContent=['This draft includes '+new Intl.ListFormat('en').format(selected.map(id=>objects[id]))+'.',draft.note,
   'The modeled baseline contains '+profileLabels[draft.profile]+'. Check provisioning for other modules.',
   example.names.includes('sslo')?'This example includes SSLO provisioning. First use may interrupt service and leave a residual setting.':''
  ].filter(Boolean).join(' ');
  source.textContent=draft.proposal;
  panel.hidden=!correction;
  before.textContent=correction?.before??'';
  after.textContent=correction?.after??'';
  heading.hidden=after.hidden=!correction?.after;
  remedy.textContent=correction?correction.guidance:'';
  fix.textContent=correction?.kind==='repair'?'Correct and verify offline':
   correction?.kind==='remove'?'Remove extra TLS example and verify':'Try standard example';
  run.disabled=busy;
  fix.disabled=busy||!correction;
  alert.textContent='';
  return draft;
 }
 function edit(){
  revision++;
  pending();
  diff.open=false;
  render();
 }
 for(const input of filters)input.onchange=()=>{refreshChoices();edit()};
 clear.onclick=()=>{
  for(const input of filters)input.value='all';
  refreshChoices();
  filters[0].focus();
 };
 for(const input of [choice,variant,profile])input.onchange=edit;
 async function check(correct){
  if(busy)return;
  const draft=render(),token=revision;
  if(correct&&!draft.correction)return;
  busy=run.disabled=fix.disabled=true;
  try{
   const proposal=correct?draft.correction.proposal:draft.proposal;
   const replaced=await apply(draft.profile,draft.baseline,proposal);
   if(correct&&replaced===true&&revision===token){
    variant.value='standard';
    diff.open=false;
    render();
   }
  }catch{
   if(revision===token)alert.textContent='Unable to open this draft. Check your current inputs and try again.';
  }finally{
   busy=run.disabled=false;
   fix.disabled=panel.hidden;
  }
 }
 run.onclick=()=>check(false);
 fix.onclick=()=>check(true);
 render();
}
