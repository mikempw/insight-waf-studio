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
 profile:'asm,ltm',prefix:'st91',transport:null};
const transportPrefix='flow91';

export function buildService(options={}){
 if(!options||typeof options!=='object'||Array.isArray(options)||
    Reflect.ownKeys(options).some(k=>!Object.hasOwn(defaults,k)))throw Error('Unknown service option.');
 const settings={...defaults,...options};
 const {profile,missing,transport}=settings;
 if(![null,'tcp','udp'].includes(transport))throw Error('Select TCP or UDP for comparison.');
 if(transport&&missing)throw Error('Turn off the missing dependency before comparing TCP and UDP.');
 const defaultPrefix=transport?transportPrefix:defaults.prefix;
 const prefix=Object.hasOwn(options,'prefix')?settings.prefix:defaultPrefix;
 if(typeof profile!=='string'||!Object.hasOwn(profiles,profile))throw Error('Choose a modeled profile.');
 if(typeof prefix!=='string'||!/^[A-Za-z][A-Za-z0-9_-]{0,39}$/.test(prefix))
  throw Error('Start with a letter. Use up to 40 letters, digits, underscores or hyphens.');
 if(typeof missing!=='boolean'||features.some(([key])=>typeof settings[key]!=='boolean'))
  throw Error('Use the service checkboxes to select attachments.');
 const mask=features.reduce((n,[key],i)=>settings[key]?n|(1<<i):n,0);
 const [service,reference,ids]=services[2*mask+Number(missing)];
 const tcp=ids.map(i=>lines[i]).join('\n').replaceAll('/Common/st91_','/Common/'+prefix+'_')+'\n';
 const mismatch=transport==='udp';
 if(transport&&tcp.split(':443 ip-protocol tcp ').length!==2)throw Error('Unable to identify one HTTPS listener.');
 const proposal=mismatch?tcp.replace(':443 ip-protocol tcp ',':443 ip-protocol udp '):tcp;
 const [description,suffix]=remedies[reference]??[];
 const remedy=mismatch?'The UDP listener still uses a TCP profile. Switch only ip-protocol to tcp to match it.':
  reference?'For '+description+', replace /Common/'+prefix+'_missing with /Common/'+prefix+'_'+suffix+'.':'';
 return Object.freeze({profile,baseline:modeledBaseline(profile),proposal,remedy,
  label:transport?service+'/'+transport:service,target:mismatch?'protocol':reference,
  customized:prefix!==defaultPrefix,deploymentEnabled:false,nativeVerified:false,rollbackVerified:false});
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
 const variation=element('fieldset');
 variation.className='stackOptions';
 variation.append(element('legend','Try one variation at a time'));
 toggle(variation,'missing','Try a missing dependency');
 const compare=element('input');
 compare.type='checkbox';
 control(variation,'Compare TCP and UDP',compare,'Transport');
 const transport=element('div');
 transport.id='vStackTransportOptions';
 const protocol=control(transport,'Listener protocol',element('select'),'Protocol');
 protocol.add(new Option('UDP with a TCP profile','udp'));
 protocol.add(new Option('TCP with a TCP profile','tcp'));
 compare.setAttribute('aria-controls',transport.id);
 for(const field of [flags.missing,compare,protocol])field.setAttribute('aria-describedby',notes.id);
 variation.append(transport);
 const remedy=element('p'),fix=element('button');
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
 function currentDraft(value=protocol.value){
  const selected=Object.fromEntries(Object.entries(flags).map(([k,v])=>[k,v.checked]));
  return buildService({...selected,profile:profile.value,prefix:prefix.value,transport:compare.checked?value:null});
 }
 function render(){
  compare.disabled=flags.missing.checked;
  flags.missing.disabled=compare.checked;
  transport.hidden=!compare.checked;
  notes.textContent=[
   flags.dns.checked?'The Wide IP uses the virtual server address as a static DNS fallback. This does not test DNS answers or failover.':'',
   flags.net.checked?'The listener is restricted to the example VLAN.':'',
   flags.missing.checked?'Clear the missing dependency to compare transport protocols.':'',
   compare.checked?'Compatibility example only. Both versions keep the TCP profile. Only ip-protocol changes between TCP and UDP. This does not verify TMM traffic.':'',
   'Check provisioning separately for features outside '+profiles[profile.value]+'.'
  ].filter(Boolean).join(' ');
  try{
   const draft=currentDraft();
   source.textContent=draft.proposal;
   remedy.textContent=draft.remedy;
   fix.textContent=compare.checked?'Use TCP and verify offline':'Restore reference in preview';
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
 for(const field of [profile,protocol,...Object.values(flags)])field.onchange=edit;
 let automaticPrefix=false;
 compare.onchange=()=>{
  if(compare.checked){
   automaticPrefix=prefix.value===defaults.prefix;
   if(automaticPrefix)prefix.value=transportPrefix;
   protocol.value='udp';
  }else if(automaticPrefix)prefix.value=defaults.prefix;
  edit();
 };
 prefix.oninput=()=>{automaticPrefix=false;edit()};
 fix.onclick=()=>{
  if(busy)return;
  if(compare.checked)return generate(true);
  flags.missing.checked=false;
  edit();preview.open=true;run.focus();
 };
 run.onclick=()=>generate(false);
 async function generate(correctProtocol){
  if(busy)return;
  const previewDraft=render();
  if(!previewDraft||correctProtocol&&previewDraft.target!=='protocol')return;
  busy=run.disabled=fix.disabled=true;
  try{
   const draft=correctProtocol?currentDraft('tcp'):previewDraft;
   // The verifier owns replacement confirmation. Keep the UDP preview on cancel.
   const accepted=await apply(draft.profile,draft.baseline,draft.proposal);
   if(correctProtocol&&accepted){
    protocol.value='tcp';
    render();
   }
  }
  catch{error.textContent='Unable to open this service draft. Check the editor and try again.'}
  finally{busy=fix.disabled=false;run.disabled=prefix.getAttribute('aria-invalid')==='true'}
 }
 render();
}
