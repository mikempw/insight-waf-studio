// A fixed set of connected, synthetic HTTPS services. This module has no
// transport or verdict source. Pass the full draft to the existing verifier.
import {modeledBaseline} from './merge-generator.mjs';
import {lines,services} from './rc91-service-templates.mjs';

const profiles={'asm,ltm':'ASM + LTM','apm,ltm':'APM + LTM'};
const features=[
 ['asm','WAF policy (ASM)'],['apm','Access profile (APM)'],['afm','Firewall policy (AFM)'],
 ['dns','DNS fallback (GTM)'],['net','VLAN restriction']
];
const remedies={
 pool:['the virtual server’s pool','pool'],
 asm:['the WAF policy in the LTM policy action','guard'],
 apm:['the access policy in the APM profile','ap'],
 afm:['the virtual server’s firewall policy','edge']
};
const defaults={asm:true,apm:false,afm:false,dns:false,net:false,missing:false,
 profile:'asm,ltm',prefix:'st91'};

export function buildService(options={}){
 if(!options||typeof options!=='object'||Array.isArray(options)||
    Reflect.ownKeys(options).some(k=>!Object.hasOwn(defaults,k)))throw Error('Unknown service option.');
 const settings={...defaults,...options};
 const {profile,prefix,missing}=settings;
 if(typeof profile!=='string'||!Object.hasOwn(profiles,profile))throw Error('Choose a modeled profile.');
 if(typeof prefix!=='string'||!/^[A-Za-z][A-Za-z0-9_-]{0,39}$/.test(prefix))
  throw Error('Start with a letter. Use up to 40 letters, digits, underscores or hyphens.');
 if(typeof missing!=='boolean'||features.some(([key])=>typeof settings[key]!=='boolean'))
  throw Error('Use the service checkboxes to select attachments.');
 const mask=features.reduce((n,[key],i)=>settings[key]?n|(1<<i):n,0);
 const [label,target,ids]=services[2*mask+Number(missing)];
 const proposal=ids.map(i=>lines[i]).join('\n').replaceAll('/Common/st91_','/Common/'+prefix+'_')+'\n';
 const [description,suffix]=remedies[target]??[];
 const remedy=target?'For '+description+', replace /Common/'+prefix+'_missing with /Common/'+prefix+'_'+suffix+'.':'';
 return Object.freeze({profile,baseline:modeledBaseline(profile),proposal,label,target,remedy,
  customized:prefix!=='st91',deploymentEnabled:false,nativeVerified:false,rollbackVerified:false});
}

function element(tag,text){
 const node=document.createElement(tag);
 if(text)node.textContent=text;
 return node;
}
function control(parent,title,node,id){
 const label=element('label');
 node.id='vStack'+id;
 if(node.type==='checkbox'){
  label.className='stackToggle';
  label.append(node,element('span',title));
 }else{
  label.textContent=title;
  label.append(node);
 }
 parent.append(label);
 return node;
}

export function mountServiceBuilder(root,{pending,apply}){
 const settings=element('div'),options=element('fieldset'),choices=element('div');
 settings.className='stackSettings';
 options.className='stackOptions';
 choices.className='stackChoices';
 options.append(element('legend','Optional service features'),choices);
 const profile=control(settings,'Modeled profile',element('select'),'Profile');
 for(const [value,label] of Object.entries(profiles))profile.add(new Option(label,value));
 const prefix=control(settings,'Object prefix',element('input'),'Prefix');
 prefix.value=defaults.prefix;prefix.maxLength=40;prefix.spellcheck=false;
 prefix.setAttribute('aria-describedby','vStackError');
 const flags={};
 function toggle(parent,key,title){
  const box=element('input');
  box.type='checkbox';
  box.checked=defaults[key];
  flags[key]=control(parent,title,box,key[0].toUpperCase()+key.slice(1));
 }
 for(const [key,title] of features)toggle(choices,key,title);
 const notes=element('p');
 notes.id='vStackScope';notes.setAttribute('role','status');
 const variation=element('div');
 toggle(variation,'missing','Try a missing dependency');
 const remedy=element('p'),fix=element('button','Restore reference in preview');
 remedy.id='vStackRemedy';remedy.setAttribute('role','status');
 fix.id='vStackFix';fix.type='button';
 variation.append(remedy,fix);
 const preview=element('details'),source=element('pre');
 source.id='vStackPreview';
 preview.append(element('summary','Preview service configuration'),source);
 const error=element('p'),run=element('button','Generate and verify offline');
 error.id='vStackError';error.className='bad';error.setAttribute('role','alert');
 run.type='button';run.id='vStackGenerate';
 root.replaceChildren(
  element('p','One HTTPS virtual server uses TLS, a pool and two example backends. This offline draft does not create services or test traffic.'),
  settings,options,notes,variation,preview,error,run);
 let busy=false;
 function render(){
  const selected=Object.fromEntries(Object.entries(flags).map(([k,v])=>[k,v.checked]));
  notes.textContent=[
   selected.dns?'The Wide IP uses the virtual server address as a static DNS fallback. This does not test DNS answers or failover.':'',
   selected.net?'The listener is restricted to the example VLAN.':'',
   'Check provisioning separately for features outside '+profiles[profile.value]+'.'
  ].filter(Boolean).join(' ');
  try{
   const draft=buildService({...selected,profile:profile.value,prefix:prefix.value});
   source.textContent=draft.proposal;
   remedy.textContent=draft.remedy;
   remedy.hidden=fix.hidden=!draft.target;
   error.textContent='';
   prefix.removeAttribute('aria-invalid');
   run.disabled=busy;
   return draft;
  }catch(e){
   prefix.setAttribute('aria-invalid','true');
   source.textContent=remedy.textContent='';
   remedy.hidden=fix.hidden=run.disabled=true;
   error.textContent=e.message;
   return null;
  }
 }
 const edit=()=>{pending();render()};
 for(const field of [profile,...Object.values(flags)])field.onchange=edit;
 prefix.oninput=edit;
 fix.onclick=()=>{
  if(busy)return;
  flags.missing.checked=false;
  edit();preview.open=true;run.focus();
 };
 run.onclick=async()=>{
  if(busy)return;
  const draft=render();
  if(!draft)return;
  busy=run.disabled=true;
  try{await apply(draft.profile,draft.baseline,draft.proposal)}
  catch{error.textContent='Unable to open this service draft. Check the editor and try again.'}
  finally{busy=false;run.disabled=prefix.getAttribute('aria-invalid')==='true'}
 };
 render();
}
