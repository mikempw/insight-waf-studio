// Fixed, independent declarations. No device or verdict lookup occurs here.
// The verifier owns replacement confirmation and checks the complete draft.
import {modeledBaseline} from './merge-generator.mjs';
import {familyLabels,profileLabels,familyVariation} from './rc91-pair-builder.mjs';
import {pairs,templates} from './rc91-pair-templates.mjs';

// Each row selects a group and the one family that changes in its variation.
// The test suite checks the order and exact bytes against rc91-triples.mjs.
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
  // Do not include the separate shared TLS control of a two-family example.
  if(variation.length===2&&variation[index]!==regular[index])control.set(name,variation[index]);
 });
}
const examples=choices.map(([key,altered])=>{
 const names=key.split('+'),id=control.get(altered);
 const {kind,note,guidance}=familyVariation(id);
 const template=name=>templates[standard.get(name)];
 const proposal=names.map(template).join('');
 return {key,names,altered,title:names.map(n=>familyLabels[n]).join(' + '),
  standard:proposal,control:names.map(n=>n===altered?templates[id]:template(n)).join(''),note,
  correction:Object.freeze({kind,guidance:guidance.replace('standard pair','standard example'),
   before:templates[id],after:template(altered),proposal})};
});

export function buildTriple(options={}){
 if(!options||typeof options!=='object'||Array.isArray(options)||
    Reflect.ownKeys(options).some(k=>!['index','variant','profile'].includes(k)))
  throw Error('Choose a fixed three-family example.');
 const {index=0,variant='standard',profile='asm,ltm'}=options;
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
 const filter=select(root,'Family','Filter by family',{all:'All families',...familyLabels});
 const choice=select(root,'Case','Three-family example',{});
 function refreshChoices(){
  const selected=choice.value;
  choice.replaceChildren();
  for(const [index,example] of examples.entries()){
   if(filter.value==='all'||example.names.includes(filter.value))choice.add(new Option(example.title,String(index)));
  }
  if([...choice.options].some(o=>o.value===selected))choice.value=selected;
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
 const before=el('pre'),after=el('pre');
 diff.append(el('summary','Compare affected declarations'),el('strong','Test variation'),before,
  el('strong','Standard example'),after);
 panel.append(remedy,diff,fix);
 root.append(note,preview,alert,run,panel);
 let revision=0,busy=false;
 function render(){
  const draft=buildTriple({index:choice.selectedIndex<0?-1:Number(choice.value),variant:variant.value,profile:profile.value});
  const example=examples[draft.index],correction=draft.correction;
  note.textContent=[example.title+'.',draft.note,
   'The modeled baseline contains '+profileLabels[draft.profile]+'. Check provisioning for other modules.',
   example.names.includes('sslo')?'This example includes SSLO provisioning. First use may interrupt service and leave a residual setting.':''
  ].filter(Boolean).join(' ');
  source.textContent=draft.proposal;
  panel.hidden=!correction;
  before.textContent=correction?.before??'';
  after.textContent=correction?.after??'';
  remedy.textContent=correction?correction.guidance:'';
  fix.textContent=correction?.kind==='repair'?'Correct and verify offline':'Try standard example';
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
 filter.onchange=()=>{refreshChoices();edit()};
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
