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
// Mutate references on the fixed template before applying a custom prefix.
// The diagnostic examples are independent of the appliance observations.
const links=[
 ['server-profile','Server SSL profile',null,'/Common/st91_guard_tls { context serverside }'],
 ['tls-parent','Parent SSL profile',null,'defaults-from /Common/serverssl'],
 ['monitor','HTTPS health monitor',null,'monitor /Common/https'],
 ['asm-action','WAF policy in ASM action','asm','asm enable policy /Common/st91_guard'],
 ['ltm-policy','LTM policy on virtual server','asm','policies { /Common/st91_enforce'],
 ['apm-policy','Access policy in APM profile','apm','{ access-policy /Common/st91_ap '],
 ['apm-profile','Access profile on virtual server','apm','/Common/st91_access { }'],
 ['firewall','Firewall policy','afm','fw-enforced-policy /Common/st91_edge'],
 ['dns-pool','DNS pool on Wide IP','dns','pools { /Common/st91_dnspool'],
 ['vlan','VLAN on virtual server','net','vlans { /Common/st91_vlan']
];
export function serviceLinks(options){
 return availableLinks(options).map(([id])=>id);
}
function availableLinks(options){
 return links.filter(([,,key])=>!key||options[key]);
}
const contexts=[
 ['forward','TCP and HTTP on both sides'],
 ['tcp-clientside','TCP on the client side only'],
 ['tcp-serverside','TCP on the server side only'],
 ['http-clientside','HTTP on the client side only'],
 ['http-serverside','HTTP on the server side only'],
 ['web-no-http','Web security without HTTP'],
 ['web-http','Web security with HTTP']
];
function profileExample(template,context,asm){
 const replace=(from,to)=>{
  if(template.split(from).length!==2)throw Error('Cannot identify a single listener attachment.');
  template=template.replace(from,to);
 };
 if(context.startsWith('web-')){
  replace(' persist { /Common/cookie { default yes } }','');
  if(!asm)replace('profiles {','profiles { /Common/websecurity { }');
  if(context==='web-no-http')replace(' /Common/http { }','');
 }else if(context!=='forward'){
  const [name,side]=context.split('-');
  replace('/Common/'+name+' { }','/Common/'+name+' { context '+side+' }');
 }
 return template;
}
const defaults={asm:true,apm:false,afm:false,dns:false,net:false,missing:false,
 profile:'asm,ltm',prefix:'st91',transport:null,link:null,context:null};
const transportPrefix='flow91',contextPrefix='ctx91';

export function buildService(options={}){
 if(!options||typeof options!=='object'||Array.isArray(options)||
    Reflect.ownKeys(options).some(k=>!Object.hasOwn(defaults,k)))throw Error('Unknown service option.');
 const settings={...defaults,...options};
 const {profile,missing,transport,link,context}=settings;
 if(context!==null&&(!contexts.some(([id])=>id===context)||missing||transport!==null))
  throw Error('Choose one profile example without other variations.');
 if(![null,'tcp','udp'].includes(transport))throw Error('Select TCP or UDP for comparison.');
 if(transport&&missing)throw Error('Turn off the missing dependency before comparing TCP and UDP.');
 const defaultPrefix=transport?transportPrefix:context?contextPrefix:defaults.prefix;
 const prefix=Object.hasOwn(options,'prefix')?settings.prefix:defaultPrefix;
 if(typeof profile!=='string'||!Object.hasOwn(profiles,profile))throw Error('Choose a modeled profile.');
 if(typeof prefix!=='string'||!/^[A-Za-z][A-Za-z0-9_-]{0,39}$/.test(prefix))
  throw Error('Start with a letter. Use up to 40 letters, digits, underscores or hyphens.');
 if(typeof missing!=='boolean'||features.some(([key])=>typeof settings[key]!=='boolean'))
  throw Error('Use the service checkboxes to select attachments.');
 const mask=features.reduce((n,[key],i)=>settings[key]?n|(1<<i):n,0);
 const [service,reference,ids]=services[2*mask+Number(missing&&link===null)];
 let template=ids.map(i=>lines[i]).join('\n')+'\n';
 const rename=text=>text.replaceAll('/Common/st91_','/Common/'+prefix+'_');
 let advice='';
 if(link!==null){
  const selection=availableLinks(settings).find(([id])=>id===link);
  if(!missing||!selection)throw Error('Choose a dependency used by this service.');
  const [,title,,needle]=selection;
  if(template.split(needle).length!==2)throw Error('Expected one reference.');
  const path=needle.match(/\/Common\/[a-z0-9_]+/)[0];
  template=template.replace(needle,needle.replace(path,'/Common/st91_gap'));
  advice=title+' is missing. Replace /Common/'+prefix+'_gap with '+rename(path)+'.';
 }
 const oneSide=context&&context.includes('side');
 if(context){
  template=profileExample(template,context,settings.asm);
  if(context==='web-no-http')advice='Compare with the HTTP profile restored. Both examples omit cookie persistence.';
  else if(oneSide)advice='Compare with the '+context.split('-')[0].toUpperCase()+' profile applied to both sides of the connection.';
 }
 const tcp=rename(template);
 const mismatch=transport==='udp';
 if(transport&&tcp.split(':443 ip-protocol tcp ').length!==2)throw Error('Unable to identify one HTTPS listener.');
 const proposal=mismatch?tcp.replace(':443 ip-protocol tcp ',':443 ip-protocol udp '):tcp;
 const [description,suffix]=remedies[reference]??[];
 const remedy=mismatch?'The UDP listener still uses a TCP profile. Switch only ip-protocol to tcp to match it.':
  reference?'For '+description+', replace /Common/'+prefix+'_missing with /Common/'+prefix+'_'+suffix+'.':'';
 return Object.freeze({profile,baseline:modeledBaseline(profile),proposal,remedy:advice||remedy,
  label:transport||context?service+'/'+(transport||context):service,
  target:mismatch?'protocol':oneSide||context==='web-no-http'?context:link??reference,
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
 const linkBox=element('div');
 linkBox.id='vStackLinkOptions';
 const link=control(linkBox,'Reference to remove',element('select'),'Link');
 flags.missing.setAttribute('aria-controls',linkBox.id);
 function updateLinks(){
  linkBox.hidden=!flags.missing.checked;
  const prior=link.value;
  const choices=availableLinks(Object.fromEntries(features.map(([key])=>[key,flags[key].checked])));
  link.replaceChildren(new Option('Suggested for this service',''),...choices.map(([id,title])=>new Option(title,id)));
  if(choices.some(([id])=>id===prior))link.value=prior;
 }
 variation.append(linkBox);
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
 const compareProfiles=element('input');
 compareProfiles.type='checkbox';
 control(variation,'Compare profile attachments',compareProfiles,'CompareProfiles');
 const contextBox=element('div');
 contextBox.id='vStackContextOptions';
 const context=control(contextBox,'Listener profiles',element('select'),'Context');
 for(const [id,title] of contexts)context.add(new Option(title,id));
 compareProfiles.setAttribute('aria-controls',contextBox.id);
 context.setAttribute('aria-describedby',notes.id);
 variation.append(contextBox);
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
  return buildService({...selected,link:selected.missing&&link.value||null,profile:profile.value,
   prefix:prefix.value,context:compareProfiles.checked?context.value:null,transport:compare.checked?value:null});
 }
 function render(){
  updateLinks();
  compare.disabled=flags.missing.checked||compareProfiles.checked;
  flags.missing.disabled=compare.checked||compareProfiles.checked;
  compareProfiles.disabled=flags.missing.checked||compare.checked;
  contextBox.hidden=!compareProfiles.checked;
  transport.hidden=!compare.checked;
  notes.textContent=[
   flags.dns.checked?'The Wide IP uses the virtual server address as a static DNS fallback. This does not test DNS answers or failover.':'',
   flags.net.checked?'The listener is restricted to the example VLAN.':'',
   flags.missing.checked?'Clear the missing dependency to compare transport protocols.':'',
   compare.checked?'Compatibility example only. Both versions keep the TCP profile. Only ip-protocol changes between TCP and UDP. This does not verify TMM traffic.':'',
   compareProfiles.checked&&context.value.startsWith('web-')?'Both examples attach the Web Security profile and omit cookie persistence. The WAF checkbox controls the policy attachment.':'',
   'Check provisioning separately for features outside '+profiles[profile.value]+'.'
  ].filter(Boolean).join(' ');
  try{
   const draft=currentDraft();
   source.textContent=draft.proposal;
   remedy.textContent=draft.remedy;
   fix.textContent=compare.checked?'Use TCP and verify offline':compareProfiles.checked?
    (context.value==='web-no-http'?'Restore HTTP in preview':'Use both sides in preview'):'Restore reference in preview';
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
 for(const field of [profile,protocol,link,context,...Object.values(flags)])field.onchange=edit;
 let automaticPrefix=false;
 function switchPrefix(enabled,suggested){
  if(enabled){
   automaticPrefix=prefix.value===defaults.prefix;
   if(automaticPrefix)prefix.value=suggested;
  }else if(automaticPrefix)prefix.value=defaults.prefix;
  edit();
 }
 compare.onchange=()=>{
  if(compare.checked)protocol.value='udp';
  switchPrefix(compare.checked,transportPrefix);
 };
 compareProfiles.onchange=()=>switchPrefix(compareProfiles.checked,contextPrefix);
 prefix.oninput=()=>{automaticPrefix=false;edit()};
 fix.onclick=()=>{
  if(busy)return;
  if(compare.checked)return generate(true);
  if(compareProfiles.checked)context.value=context.value==='web-no-http'?'web-http':'forward';
  else flags.missing.checked=false;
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
